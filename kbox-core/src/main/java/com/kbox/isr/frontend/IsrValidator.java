package com.kbox.isr.frontend;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Frontend validator.
 *
 * <p>It checks the facts the parser collected and runs ASM's structural
 * verifier over the original bytes. No check is simulated: every finding is
 * derived from the parsed model or from {@link CheckClassAdapter} output.</p>
 *
 * <p>Checks:</p>
 * <ul>
 *   <li>class-file version support level;</li>
 *   <li>constant-pool size agreement with ASM;</li>
 *   <li>unknown attributes (preserved) are reported;</li>
 *   <li>frontend cross-check warnings are surfaced;</li>
 *   <li>stack depth is non-negative and fits {@code max_stack};</li>
 *   <li>local slots fit {@code max_locals};</li>
 *   <li>branch/switch targets are instruction boundaries;</li>
 *   <li>exception-table ranges and handler targets are valid;</li>
 *   <li>ASM {@link CheckClassAdapter} verification of the original bytes.</li>
 * </ul>
 */
public final class IsrValidator {

    private IsrValidator() {
    }

    public static IsrValidationResult validate(byte[] bytes)
            throws IsrClassFormatException {
        return validate(IsrClassParser.parse(bytes));
    }

    public static IsrValidationResult validate(IsrClassFile cls) {
        IsrValidationResult result = new IsrValidationResult(cls.getName());

        if (cls.getVersionLevel() == IsrVersionSupport.Level.CONDITIONAL) {
            result.addWarning("VERSION_CONDITIONAL",
                    "Class-file major " + cls.getMajor() + " ("
                            + IsrVersionSupport.describe(cls.getMajor())
                            + ") is accepted but not covered by the test suite");
        }

        if (!cls.isCpCountMatches()) {
            result.addError("CP_COUNT_MISMATCH",
                    "Independent constant-pool size disagrees with ASM");
        }

        List<IsrRawAttribute> classAttrs = cls.getUnknownClassAttributes();
        for (int i = 0; i < classAttrs.size(); i++) {
            IsrRawAttribute a = classAttrs.get(i);
            result.addWarning("UNKNOWN_ATTRIBUTE",
                    "Preserved unknown class attribute " + a.getName()
                            + " (" + a.getLength() + " bytes)");
        }
        for (IsrField f : cls.getFields()) {
            for (IsrRawAttribute a : f.getUnknownAttributes()) {
                result.addWarning("UNKNOWN_ATTRIBUTE", "Field " + f.getName()
                        + " carries unknown attribute " + a.getName());
            }
        }
        for (IsrMethod m : cls.getMethods()) {
            for (IsrRawAttribute a : m.getUnknownAttributes()) {
                result.addWarning("UNKNOWN_ATTRIBUTE", "Method " + m.getName()
                        + m.getDescriptor() + " carries unknown attribute " + a.getName());
            }
            for (IsrRawAttribute a : m.getUnknownCodeAttributes()) {
                result.addWarning("UNKNOWN_ATTRIBUTE", "Code of " + m.getName()
                        + m.getDescriptor() + " carries unknown attribute " + a.getName());
            }
        }

        List<String> frontendWarnings = cls.getFrontendWarnings();
        for (int i = 0; i < frontendWarnings.size(); i++) {
            result.addWarning("FRONTEND_WARNING", frontendWarnings.get(i));
        }

        for (IsrMethod m : cls.getMethods()) {
            validateMethod(m, result);
        }

        verifyWithAsm(cls, result);
        return result;
    }

    // ------------------------------------------------------------------
    // Per-method checks
    // ------------------------------------------------------------------

    private static void validateMethod(IsrMethod m, IsrValidationResult result) {
        if (!m.hasCode()) {
            return;
        }
        String name = m.getName();
        String desc = m.getDescriptor();
        List<IsrInstruction> instructions = m.getInstructions();
        int codeLength = m.getCodeLength();

        Set<Integer> starts = new HashSet<Integer>();
        for (int i = 0; i < instructions.size(); i++) {
            int bci = instructions.get(i).getBci();
            if (bci >= 0) {
                starts.add(Integer.valueOf(bci));
            }
        }

        int maxStackSeen = 0;
        int maxLocalsSeen = 0;
        boolean stackMissing = false;
        for (int i = 0; i < instructions.size(); i++) {
            IsrInstruction ins = instructions.get(i);
            if (ins.hasStackInfo()) {
                if (ins.getStackBefore() < 0) {
                    result.add(IsrValidationResult.Severity.ERROR, "STACK_NEGATIVE",
                            name, desc, ins.getBci(), "Negative stack depth");
                } else {
                    maxStackSeen = Math.max(maxStackSeen, ins.getStackBefore());
                    if (ins.getStackAfter() >= 0) {
                        maxStackSeen = Math.max(maxStackSeen, ins.getStackAfter());
                    }
                }
            } else {
                stackMissing = true;
            }

            int required = requiredLocals(ins);
            if (required > maxLocalsSeen) {
                maxLocalsSeen = required;
            }

            if (m.isBciExact()) {
                checkTargets(ins, starts, codeLength, name, desc, result);
            }
        }

        List<IsrMethod.LocalVariable> locals = m.getLocalVariables();
        for (int i = 0; i < locals.size(); i++) {
            IsrMethod.LocalVariable lv = locals.get(i);
            int end = lv.getIndex() + Type.getType(lv.getDescriptor()).getSize();
            if (end > maxLocalsSeen) {
                maxLocalsSeen = end;
            }
        }

        if (m.isStackAvailable() && maxStackSeen > m.getMaxStack()) {
            result.add(IsrValidationResult.Severity.ERROR, "MAX_STACK_TOO_SMALL",
                    name, desc, -1, "Observed stack depth " + maxStackSeen
                            + " exceeds max_stack " + m.getMaxStack());
        }
        if (maxLocalsSeen > m.getMaxLocals()) {
            result.add(IsrValidationResult.Severity.ERROR, "MAX_LOCALS_TOO_SMALL",
                    name, desc, -1, "Required local slot end " + maxLocalsSeen
                            + " exceeds max_locals " + m.getMaxLocals());
        }

        if (m.isBciExact() && stackMissing && !m.hasLegacySubroutine()) {
            int missing = 0;
            for (int i = 0; i < instructions.size(); i++) {
                if (!instructions.get(i).hasStackInfo()) {
                    missing++;
                }
            }
            result.add(IsrValidationResult.Severity.INFO, "STACK_UNAVAILABLE",
                    name, desc, -1, missing + " instruction(s) without a data-flow frame");
        }

        List<IsrMethod.TryCatch> handlers = m.getExceptionTable();
        for (int i = 0; i < handlers.size(); i++) {
            IsrMethod.TryCatch t = handlers.get(i);
            if (t.getStartBci() < 0 || t.getEndBci() < 0 || t.getHandlerBci() < 0) {
                if (m.isBciExact()) {
                    result.add(IsrValidationResult.Severity.ERROR, "TRYCATCH_RANGE",
                            name, desc, -1, "Exception table entry without BCI: " + t);
                }
                continue;
            }
            if (t.getStartBci() >= t.getEndBci() || t.getEndBci() > codeLength) {
                result.add(IsrValidationResult.Severity.ERROR, "TRYCATCH_RANGE",
                        name, desc, t.getStartBci(), "Invalid protected range " + t);
            }
            if (!starts.contains(Integer.valueOf(t.getHandlerBci()))) {
                result.add(IsrValidationResult.Severity.ERROR, "TRYCATCH_RANGE",
                        name, desc, t.getHandlerBci(), "Handler is not an instruction boundary");
            }
        }
    }

    private static void checkTargets(IsrInstruction ins, Set<Integer> starts,
                                     int codeLength, String name, String desc,
                                     IsrValidationResult result) {
        if (ins.getKind() == IsrInstruction.Kind.CONDITIONAL
                || ins.getKind() == IsrInstruction.Kind.GOTO) {
            checkTarget(ins.getJumpTarget(), starts, codeLength, name, desc,
                    ins.getBci(), result);
        } else if (ins.getKind() == IsrInstruction.Kind.SWITCH) {
            checkTarget(ins.getJumpTarget(), starts, codeLength, name, desc,
                    ins.getBci(), result);
            int[] targets = ins.getSwitchTargets();
            if (targets != null) {
                for (int i = 0; i < targets.length; i++) {
                    checkTarget(targets[i], starts, codeLength, name, desc,
                            ins.getBci(), result);
                }
            }
        }
    }

    private static void checkTarget(int target, Set<Integer> starts, int codeLength,
                                    String name, String desc, int bci,
                                    IsrValidationResult result) {
        if (target < 0) {
            result.add(IsrValidationResult.Severity.ERROR, "JUMP_TARGET",
                    name, desc, bci, "Missing jump target");
            return;
        }
        if (target != codeLength && !starts.contains(Integer.valueOf(target))) {
            result.add(IsrValidationResult.Severity.ERROR, "JUMP_TARGET",
                    name, desc, bci, "Jump target " + target
                            + " is not an instruction boundary");
        }
    }

    /** Highest local slot end used by one instruction, or 0 when unused. */
    private static int requiredLocals(IsrInstruction ins) {
        int op = ins.getOpcode();
        int var = ins.getVarIndex();
        if (var >= 0) {
            if (op == Opcodes.LLOAD || op == Opcodes.DLOAD
                    || op == Opcodes.LSTORE || op == Opcodes.DSTORE) {
                return var + 2;
            }
            return var + 1;
        }
        // Implicit _0.._3 forms carry no explicit operand. 26..45 are
        // iload_0..aload_3, 59..78 istore_0..astore_3; ASM defines no
        // constants for these compact forms.
        if (op >= 26 && op <= 45) {
            int local = (op - 26) & 3;
            boolean wide = (op >= 30 && op <= 33) || (op >= 38 && op <= 41);
            return local + (wide ? 2 : 1);
        }
        if (op >= 59 && op <= 78) {
            int local = (op - 59) & 3;
            boolean wide = (op >= 63 && op <= 66) || (op >= 71 && op <= 74);
            return local + (wide ? 2 : 1);
        }
        return 0;
    }

    // ------------------------------------------------------------------
    // ASM structural verification
    // ------------------------------------------------------------------

    private static void verifyWithAsm(IsrClassFile cls, IsrValidationResult result) {
        boolean legacy = false;
        for (IsrMethod m : cls.getMethods()) {
            if (m.hasLegacySubroutine()) {
                legacy = true;
                break;
            }
        }
        if (legacy) {
            result.addInfo("ASM_VERIFY_SKIPPED",
                    "Legacy JSR/RET subroutine present; ASM verifier does not support it");
            return;
        }
        if (cls.isModule()) {
            result.addInfo("ASM_VERIFY_SKIPPED", "Module-info class");
            return;
        }
        byte[] bytes = cls.getOriginalBytes();
        if (bytes == null) {
            result.addInfo("ASM_VERIFY_SKIPPED", "Original bytes not retained");
            return;
        }
        StringWriter sw = new StringWriter();
        PrintWriter pw = new PrintWriter(sw);
        try {
            CheckClassAdapter.verify(new ClassReader(bytes), false, pw);
            pw.flush();
        } catch (RuntimeException e) {
            result.addError("ASM_VERIFY", "ASM verifier threw " + e);
            return;
        }
        String text = sw.toString().trim();
        if (!text.isEmpty()) {
            result.addError("ASM_VERIFY", "ASM verification reported:\n" + text);
        }
    }
}
