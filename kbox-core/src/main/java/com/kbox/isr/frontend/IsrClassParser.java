package com.kbox.isr.frontend;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InnerClassNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LocalVariableNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.RecordComponentNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * ISR-X class-file frontend entry point.
 *
 * <p>Parsing strategy: two independent decoders run over the same bytes.</p>
 * <ol>
 *   <li>{@link IsrRawClassScanner} walks the structure itself and keeps exact
 *       Code offsets plus every unknown attribute.</li>
 *   <li>ASM builds the tree model used for signatures, annotations, nest /
 *       record / module metadata.</li>
 *   <li>{@link IsrCodeScanner} decodes the Code array itself, and the resulting
 *       (offset, opcode) stream is cross-checked against ASM's instruction
 *       list. Only when both agree does the method get exact BCIs; otherwise
 *       {@link IsrMethod#isBciExact()} is false and a warning is recorded.</li>
 * </ol>
 *
 * <p>Stack depths come from ASM's {@link Analyzer} with a
 * {@link BasicInterpreter}. Methods containing legacy JSR/RET subroutines are
 * not analyzable by ASM; they are still parsed, but report
 * {@link IsrMethod#isStackAvailable()} = false.</p>
 *
 * <p>Pure Java 8 API; no JUnit, no network, no external state.</p>
 */
public final class IsrClassParser {

    private IsrClassParser() {
    }

    public static IsrClassFile parse(byte[] bytes) throws IsrClassFormatException {
        return parse(bytes, IsrAttributePolicy.PRESERVE);
    }

    public static IsrClassFile parse(byte[] bytes, IsrAttributePolicy policy)
            throws IsrClassFormatException {
        IsrAttributePolicy effective = policy == null ? IsrAttributePolicy.PRESERVE : policy;

        // Step 1: independent structural scan (constant pool + raw attributes).
        IsrRawClass raw = IsrRawClassScanner.scan(bytes);

        List<String> warnings = new ArrayList<String>();
        if (effective == IsrAttributePolicy.REJECT) {
            rejectUnknownAttributes(raw);
        }

        // Step 2: ASM tree model.
        ClassNode cn = new ClassNode();
        ClassReader reader;
        try {
            reader = new ClassReader(bytes);
            reader.accept(cn, 0);
        } catch (RuntimeException e) {
            throw new IsrClassFormatException("ASM failed to read class: " + e, e);
        }

        IsrClassFile.Builder b = new IsrClassFile.Builder();
        b.minor = raw.getMinor();
        b.major = raw.getMajor();
        b.access = cn.access;
        b.name = cn.name;
        b.superName = cn.superName;
        b.interfaces = cn.interfaces == null
                ? new ArrayList<String>() : new ArrayList<String>(cn.interfaces);
        b.signature = cn.signature;
        b.sourceFile = cn.sourceFile;
        b.constantPool = raw.getConstantPool();
        b.unknownClassAttributes = new ArrayList<IsrRawAttribute>(
                raw.getUnknownClassAttributes());
        b.frontendWarnings = warnings;
        b.nestHost = cn.nestHostClass;
        b.nestMembers = cn.nestMembers == null
                ? new ArrayList<String>() : new ArrayList<String>(cn.nestMembers);
        b.permittedSubclasses = cn.permittedSubclasses == null
                ? new ArrayList<String>() : new ArrayList<String>(cn.permittedSubclasses);
        b.enclosingClass = cn.outerClass;
        b.enclosingMethodName = cn.outerMethod;
        b.enclosingMethodDesc = cn.outerMethodDesc;
        b.innerClassCount = cn.innerClasses == null ? 0 : cn.innerClasses.size();
        b.annotationCount = size(cn.visibleAnnotations) + size(cn.invisibleAnnotations);
        b.moduleName = cn.module == null ? null : cn.module.name;
        b.originalBytes = bytes.clone();

        if (cn.recordComponents != null) {
            for (RecordComponentNode rc : cn.recordComponents) {
                b.recordComponents.add(new IsrClassFile.RecordComponent(
                        rc.name, rc.descriptor, rc.signature));
            }
        }

        if (cn.name != null && raw.getClassName() != null
                && !cn.name.equals(raw.getClassName())) {
            warnings.add("Class name mismatch: ASM=" + cn.name
                    + " raw=" + raw.getClassName());
        }

        // Step 3: constant-pool cross-check.
        int asmItemCount = reader.getItemCount();
        b.cpCountMatches = asmItemCount == raw.getConstantPool().size();
        if (!b.cpCountMatches) {
            warnings.add("Constant-pool size mismatch: ASM=" + asmItemCount
                    + " raw=" + raw.getConstantPool().size());
        }

        // Step 4: fields.
        List<IsrRawClass.FieldRaw> rawFields = raw.getFields();
        for (int i = 0; i < cn.fields.size(); i++) {
            FieldNode fn = cn.fields.get(i);
            List<IsrRawAttribute> unknown = new ArrayList<IsrRawAttribute>();
            if (i < rawFields.size()) {
                IsrRawClass.FieldRaw rf = rawFields.get(i);
                unknown.addAll(rf.getUnknownAttributes());
                String rawName = utf8OrNull(raw.getConstantPool(), rf.getNameIndex());
                String rawDesc = utf8OrNull(raw.getConstantPool(), rf.getDescriptorIndex());
                if (!fn.name.equals(rawName) || !fn.desc.equals(rawDesc)) {
                    warnings.add("Field " + i + " mismatch: ASM=" + fn.name + " " + fn.desc
                            + " raw=" + rawName + " " + rawDesc);
                }
            } else {
                warnings.add("Field " + i + " has no raw counterpart");
            }
            b.fields.add(new IsrField(fn.access, fn.name, fn.desc, fn.signature,
                    fn.value, unknown));
        }
        if (rawFields.size() != cn.fields.size()) {
            warnings.add("Field count mismatch: ASM=" + cn.fields.size()
                    + " raw=" + rawFields.size());
        }

        // Step 5: methods (instruction model + BCIs + stack depths).
        List<IsrRawClass.MethodRaw> rawMethods = raw.getMethods();
        boolean allBciExact = true;
        for (int i = 0; i < cn.methods.size(); i++) {
            MethodNode mn = cn.methods.get(i);
            IsrRawClass.MethodRaw rm = i < rawMethods.size() ? rawMethods.get(i) : null;
            if (rm != null) {
                String rawName = utf8OrNull(raw.getConstantPool(), rm.getNameIndex());
                String rawDesc = utf8OrNull(raw.getConstantPool(), rm.getDescriptorIndex());
                if (!mn.name.equals(rawName) || !mn.desc.equals(rawDesc)) {
                    warnings.add("Method " + i + " mismatch: ASM=" + mn.name + mn.desc
                            + " raw=" + rawName + rawDesc);
                }
            } else {
                warnings.add("Method " + i + " has no raw counterpart");
            }

            BuiltMethod built = buildCode(cn, mn, rm, bytes, warnings);
            allBciExact = allBciExact && built.bciExact;

            b.methods.add(new IsrMethod(mn.access, mn.name, mn.desc, mn.signature,
                    mn.maxStack, mn.maxLocals,
                    mn.exceptions == null ? new ArrayList<String>() : mn.exceptions,
                    built.instructions, built.tryCatch, built.lines, built.locals,
                    built.bciExact, built.stackAvailable, built.codeLength,
                    rm == null ? new ArrayList<IsrRawAttribute>() : rm.getUnknownAttributes(),
                    rm == null ? new ArrayList<IsrRawAttribute>() : rm.getUnknownCodeAttributes(),
                    size(mn.visibleAnnotations) + size(mn.invisibleAnnotations)));
        }
        if (rawMethods.size() != cn.methods.size()) {
            warnings.add("Method count mismatch: ASM=" + cn.methods.size()
                    + " raw=" + rawMethods.size());
        }
        b.allBciExact = allBciExact;

        return b.build();
    }

    // ------------------------------------------------------------------
    // Code building
    // ------------------------------------------------------------------

    private static final class BuiltMethod {
        final List<IsrInstruction> instructions = new ArrayList<IsrInstruction>();
        final List<IsrMethod.TryCatch> tryCatch = new ArrayList<IsrMethod.TryCatch>();
        final List<IsrMethod.LineNumber> lines = new ArrayList<IsrMethod.LineNumber>();
        final List<IsrMethod.LocalVariable> locals = new ArrayList<IsrMethod.LocalVariable>();
        boolean bciExact = true;
        boolean stackAvailable = false;
        int codeLength = 0;
    }

    private static BuiltMethod buildCode(ClassNode cn, MethodNode mn,
                                         IsrRawClass.MethodRaw rm, byte[] bytes,
                                         List<String> warnings)
            throws IsrClassFormatException {
        BuiltMethod out = new BuiltMethod();
        if (mn.instructions == null || mn.instructions.size() == 0) {
            return out;
        }

        int codeOffset = rm != null && rm.hasCode() ? rm.getCodeOffset() : -1;
        int codeLength = rm != null && rm.hasCode() ? rm.getCodeLength() : 0;

        int[] decodedOffsets = null;
        int[] decodedOpcodes = null;
        if (codeOffset >= 0) {
            if (codeOffset + codeLength > bytes.length) {
                throw new IsrClassFormatException("Code range exceeds class file for "
                        + mn.name + mn.desc);
            }
            byte[] code = new byte[codeLength];
            System.arraycopy(bytes, codeOffset, code, 0, codeLength);
            out.codeLength = codeLength;
            IsrCodeScanner.Result r = IsrCodeScanner.scan(code);
            decodedOffsets = r.getOffsets();
            decodedOpcodes = r.getOpcodes();
        } else {
            warnings.add("No raw Code range for " + mn.name + mn.desc
                    + "; bytecode offsets are unavailable");
            out.bciExact = false;
        }

        // Real (opcode >= 0) instructions, their ASM list index and source line.
        List<AbstractInsnNode> real = new ArrayList<AbstractInsnNode>();
        List<Integer> listIndex = new ArrayList<Integer>();
        List<Integer> realLine = new ArrayList<Integer>();
        int currentLine = -1;
        int idx = 0;
        for (AbstractInsnNode p = mn.instructions.getFirst(); p != null; p = p.getNext(), idx++) {
            if (p instanceof LineNumberNode) {
                currentLine = ((LineNumberNode) p).line;
                continue;
            }
            if (p.getOpcode() < 0) {
                continue; // LabelNode / FrameNode
            }
            real.add(p);
            listIndex.add(Integer.valueOf(idx));
            realLine.add(Integer.valueOf(currentLine));
        }

        boolean exact = decodedOffsets != null && decodedOffsets.length == real.size();
        if (exact) {
            for (int i = 0; i < real.size(); i++) {
                if (normalizeAsmOpcode(decodedOpcodes[i]) != real.get(i).getOpcode()) {
                    exact = false;
                    break;
                }
            }
        }
        out.bciExact = exact && out.bciExact;
        if (decodedOffsets != null && !exact) {
            warnings.add("Decoded bytecode mismatch for " + mn.name + mn.desc
                    + ": decoded=" + decodedOffsets.length + " ASM=" + real.size());
        }

        int[] bci = new int[real.size()];
        for (int i = 0; i < bci.length; i++) {
            bci[i] = exact ? decodedOffsets[i] : -1;
        }

        // Map every label to the BCI of the next real instruction.
        Map<LabelNode, Integer> labelBci = new HashMap<LabelNode, Integer>();
        List<LabelNode> pending = new ArrayList<LabelNode>();
        int k = 0;
        for (AbstractInsnNode p = mn.instructions.getFirst(); p != null; p = p.getNext()) {
            if (p instanceof LabelNode) {
                pending.add((LabelNode) p);
            } else if (p.getOpcode() >= 0) {
                Integer value = Integer.valueOf(k < bci.length ? bci[k] : -1);
                for (int j = 0; j < pending.size(); j++) {
                    labelBci.put(pending.get(j), value);
                }
                pending.clear();
                k++;
            }
        }
        Integer terminal = Integer.valueOf(exact ? out.codeLength : -1);
        for (int j = 0; j < pending.size(); j++) {
            labelBci.put(pending.get(j), terminal);
        }

        // Data-flow pass for stack depths.
        Frame<BasicValue>[] frames = null;
        boolean legacy = containsLegacySubroutine(real);
        if (legacy) {
            warnings.add("Legacy JSR/RET in " + mn.name + mn.desc
                    + "; stack depths unavailable");
        } else {
            try {
                Analyzer<BasicValue> analyzer =
                        new Analyzer<BasicValue>(new BasicInterpreter());
                frames = analyzer.analyze(cn.name, mn);
            } catch (Exception e) {
                warnings.add("Data-flow analysis failed for " + mn.name + mn.desc
                        + ": " + e.getMessage());
            }
        }
        out.stackAvailable = frames != null;

        int[] stackBefore = new int[real.size()];
        Arrays.fill(stackBefore, -1);
        if (frames != null) {
            for (int i = 0; i < real.size(); i++) {
                int li = listIndex.get(i).intValue();
                if (li < frames.length && frames[li] != null) {
                    stackBefore[i] = frames[li].getStackSize();
                }
            }
        }

        Map<Integer, Integer> stackAtBci = new HashMap<Integer, Integer>();
        for (int i = 0; i < real.size(); i++) {
            if (bci[i] >= 0) {
                stackAtBci.put(Integer.valueOf(bci[i]), Integer.valueOf(stackBefore[i]));
            }
        }

        int[] stackAfter = new int[real.size()];
        Arrays.fill(stackAfter, -1);
        for (int i = 0; i < real.size(); i++) {
            if (stackBefore[i] < 0) {
                continue;
            }
            AbstractInsnNode node = real.get(i);
            IsrInstruction.Kind kind = IsrInstruction.kindOf(node.getOpcode());
            if (kind == IsrInstruction.Kind.SEQUENTIAL
                    || kind == IsrInstruction.Kind.CONDITIONAL) {
                if (i + 1 < real.size()) {
                    stackAfter[i] = stackBefore[i + 1];
                }
            } else if (kind == IsrInstruction.Kind.GOTO) {
                if (node instanceof JumpInsnNode) {
                    stackAfter[i] = stackAfterOf(
                            labelBci.get(((JumpInsnNode) node).label), stackAtBci);
                }
            } else if (kind == IsrInstruction.Kind.SWITCH) {
                Integer defaultBci = null;
                if (node instanceof TableSwitchInsnNode) {
                    defaultBci = labelBci.get(((TableSwitchInsnNode) node).dflt);
                } else if (node instanceof LookupSwitchInsnNode) {
                    defaultBci = labelBci.get(((LookupSwitchInsnNode) node).dflt);
                }
                stackAfter[i] = stackAfterOf(defaultBci, stackAtBci);
            }
            // RETURN / THROW: no successor, stackAfter stays -1.
        }

        for (int i = 0; i < real.size(); i++) {
            AbstractInsnNode node = real.get(i);
            out.instructions.add(IsrInstruction.from(node, i, bci[i],
                    stackBefore[i], stackAfter[i], stackBefore[i] >= 0,
                    realLine.get(i).intValue(), labelBci));
        }

        if (mn.tryCatchBlocks != null) {
            for (TryCatchBlockNode t : mn.tryCatchBlocks) {
                out.tryCatch.add(new IsrMethod.TryCatch(
                        bciOf(labelBci, t.start), bciOf(labelBci, t.end),
                        bciOf(labelBci, t.handler), t.type));
            }
        }

        for (AbstractInsnNode p = mn.instructions.getFirst(); p != null; p = p.getNext()) {
            if (p instanceof LineNumberNode) {
                LineNumberNode ln = (LineNumberNode) p;
                out.lines.add(new IsrMethod.LineNumber(
                        bciOf(labelBci, ln.start), ln.line));
            }
        }

        if (mn.localVariables != null) {
            for (LocalVariableNode lv : mn.localVariables) {
                out.locals.add(new IsrMethod.LocalVariable(lv.name, lv.desc, lv.signature,
                        bciOf(labelBci, lv.start), bciOf(labelBci, lv.end), lv.index));
            }
        }

        return out;
    }

    private static int stackAfterOf(Integer targetBci, Map<Integer, Integer> stackAtBci) {
        if (targetBci == null) {
            return -1;
        }
        Integer s = stackAtBci.get(targetBci);
        return s == null ? -1 : s.intValue();
    }

    private static int bciOf(Map<LabelNode, Integer> labelBci, LabelNode label) {
        Integer v = labelBci.get(label);
        return v == null ? -1 : v.intValue();
    }

    private static boolean containsLegacySubroutine(List<AbstractInsnNode> real) {
        for (int i = 0; i < real.size(); i++) {
            int op = real.get(i).getOpcode();
            if (op == Opcodes.JSR || op == Opcodes.RET || op == 201 /* jsr_w */) {
                return true;
            }
        }
        return false;
    }

    /**
     * ASM normalizes several encoded forms when building its tree: the compact
     * {@code *_0.._3} load/store opcodes become their generic forms with an
     * explicit operand, {@code ldc_w}/{@code ldc2_w} become {@code ldc}, and
     * {@code goto_w}/{@code jsr_w} become {@code goto}/{@code jsr}. The raw
     * decoder reports the encoded form, so it must be normalized the same way
     * before the two streams are compared.
     */
    private static int normalizeAsmOpcode(int op) {
        if (op >= 26 && op <= 45) {
            return 21 + (op - 26) / 4;
        }
        if (op >= 59 && op <= 78) {
            return 54 + (op - 59) / 4;
        }
        if (op == 19 || op == 20) {
            return 18; // ldc_w / ldc2_w -> ldc
        }
        if (op == 200) {
            return 167; // goto_w -> goto
        }
        if (op == 201) {
            return 168; // jsr_w -> jsr
        }
        return op;
    }

    // ------------------------------------------------------------------
    // Policy + helpers
    // ------------------------------------------------------------------

    private static void rejectUnknownAttributes(IsrRawClass raw)
            throws IsrClassFormatException {
        List<String> names = new ArrayList<String>();
        collectUnknown(names, raw.getUnknownClassAttributes());
        for (IsrRawClass.FieldRaw f : raw.getFields()) {
            collectUnknown(names, f.getUnknownAttributes());
        }
        for (IsrRawClass.MethodRaw m : raw.getMethods()) {
            collectUnknown(names, m.getUnknownAttributes());
            collectUnknown(names, m.getUnknownCodeAttributes());
        }
        if (!names.isEmpty()) {
            throw new IsrClassFormatException("Unknown attributes rejected by policy: "
                    + names);
        }
    }

    private static void collectUnknown(List<String> sink, List<IsrRawAttribute> attrs) {
        for (IsrRawAttribute a : attrs) {
            sink.add(a.getOwner() + ":" + a.getName());
        }
    }

    private static String utf8OrNull(IsrConstantPool pool, int index) {
        try {
            return pool.utf8(index);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static int size(List<?> list) {
        return list == null ? 0 : list.size();
    }

    /** Exposed for tests: every {@code InnerClasses} entry name of a class. */
    public static List<String> innerClassNames(byte[] bytes) throws IsrClassFormatException {
        ClassNode cn = new ClassNode();
        try {
            new ClassReader(bytes).accept(cn, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG);
        } catch (RuntimeException e) {
            throw new IsrClassFormatException("ASM failed to read class: " + e, e);
        }
        List<String> names = new ArrayList<String>();
        if (cn.innerClasses != null) {
            for (InnerClassNode ic : cn.innerClasses) {
                names.add(ic.name);
            }
        }
        return names;
    }
}
