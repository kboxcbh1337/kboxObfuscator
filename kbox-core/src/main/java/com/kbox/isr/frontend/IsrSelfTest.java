package com.kbox.isr.frontend;

import org.objectweb.asm.Attribute;
import org.objectweb.asm.ByteVector;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * P1 self-test for the ISR-X class-file frontend.
 *
 * <p>No JUnit: every check prints {@code [PASS]} / {@code [FAIL]} and the
 * process exits with code 1 if anything failed. Test inputs are generated with
 * ASM at runtime, plus one real javac-compiled class (this test class itself),
 * so the evidence does not depend on pre-built artifacts.</p>
 */
public final class IsrSelfTest {

    private static int passCount;
    private static int failCount;

    public static void main(String[] args) {
        run("version-gate", new Body() {
            public void run() throws Exception {
                testVersionGate();
            }
        });
        run("constant-pool", new Body() {
            public void run() throws Exception {
                testConstantPool();
            }
        });
        run("unknown-attributes", new Body() {
            public void run() throws Exception {
                testUnknownAttributes();
            }
        });
        run("instruction-model", new Body() {
            public void run() throws Exception {
                testInstructionModel();
            }
        });
        run("wide-locals", new Body() {
            public void run() throws Exception {
                testWideLocals();
            }
        });
        run("try-catch-debug", new Body() {
            public void run() throws Exception {
                testTryCatchAndDebugInfo();
            }
        });
        run("invokedynamic", new Body() {
            public void run() throws Exception {
                testInvokedynamic();
            }
        });
        run("legacy-subroutine", new Body() {
            public void run() throws Exception {
                testLegacySubroutine();
            }
        });
        run("corrupted-input", new Body() {
            public void run() throws Exception {
                testCorruptedInput();
            }
        });
        run("javac-class", new Body() {
            public void run() throws Exception {
                testJavacCompiledClass();
            }
        });

        System.out.println();
        System.out.println("ISR-X P1 SelfTest: PASS=" + passCount + " FAIL=" + failCount);
        if (failCount > 0) {
            System.exit(1);
        }
    }

    // ------------------------------------------------------------------
    // Tests
    // ------------------------------------------------------------------

    private static void testVersionGate() throws Exception {
        int[] majors = {52, 61, 65, 69};
        for (int i = 0; i < majors.length; i++) {
            final int major = majors[i];
            ClassNode cn = newClass("isr/gen/Version" + major);
            cn.version = major;
            byte[] bytes = write(cn, ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
            IsrClassFile cf = IsrClassParser.parse(bytes);
            checkEquals(major, cf.getMajor(), "major " + major + " parsed");
            check(cf.getVersionLevel() == IsrVersionSupport.Level.TESTED,
                    "major " + major + " reported TESTED");
        }

        checkEquals("Java 8", IsrVersionSupport.describe(52), "describe(52)");
        checkEquals("Java 25", IsrVersionSupport.describe(69), "describe(69)");

        try {
            IsrVersionSupport.requireSupported(70);
            check(false, "major 70 must be rejected");
        } catch (IsrClassFormatException expected) {
            check(true, "major 70 rejected: " + expected.getMessage());
        }

        ClassNode cn = newClass("isr/gen/Version70");
        cn.version = 70;
        byte[] bytes = write(cn, ClassWriter.COMPUTE_MAXS);
        try {
            IsrClassParser.parse(bytes);
            check(false, "parser must reject major 70");
        } catch (IsrClassFormatException expected) {
            check(true, "parser rejected major 70");
        }
    }

    private static void testConstantPool() throws Exception {
        ClassNode cn = newClass("isr/gen/Pool");
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC
                | Opcodes.ACC_FINAL, "L", "J", null, Long.valueOf(123456789L)));
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC
                | Opcodes.ACC_FINAL, "D", "D", null, Double.valueOf(3.5d)));
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC
                | Opcodes.ACC_FINAL, "I", "I", null, Integer.valueOf(7)));
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC
                | Opcodes.ACC_FINAL, "S", "Ljava/lang/String;", null, "hi"));

        byte[] bytes = write(cn, ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        IsrClassFile cf = IsrClassParser.parse(bytes);
        IsrConstantPool pool = cf.getConstantPool();

        int asmItems = new org.objectweb.asm.ClassReader(bytes).getItemCount();
        checkEquals(asmItems, pool.size(), "constant-pool size matches ASM");
        check(cf.isCpCountMatches(), "frontend reports cpCountMatches");

        int longIndex = -1;
        int doubleIndex = -1;
        List<IsrConstantPool.Entry> entries = pool.entries();
        for (int i = 0; i < entries.size(); i++) {
            IsrConstantPool.Entry e = entries.get(i);
            if (e.getTag() == IsrConstantPool.TAG_LONG) {
                longIndex = e.getIndex();
            } else if (e.getTag() == IsrConstantPool.TAG_DOUBLE) {
                doubleIndex = e.getIndex();
            }
        }
        check(longIndex > 0, "Long constant present");
        check(doubleIndex > 0, "Double constant present");
        check(pool.get(longIndex + 1) == null, "Long occupies two slots");
        check(pool.get(doubleIndex + 1) == null, "Double occupies two slots");
        checkEquals(123456789L, pool.get(longIndex).getNumeric(), "Long payload");

        check(cf.findField("S").getConstantValue() instanceof String,
                "String ConstantValue kept");
        checkEquals("hi", (String) cf.findField("S").getConstantValue(),
                "String ConstantValue payload");
        check(cf.findField("L").getDescriptor().equals("J"), "field descriptor is JVM form");
    }

    private static void testUnknownAttributes() throws Exception {
        ClassNode cn = newClass("isr/gen/Attrs");
        cn.attrs = new ArrayList<Attribute>();
        cn.attrs.add(new MarkerAttribute("IsrClassMarker"));

        FieldNode fn = new FieldNode(Opcodes.ACC_PUBLIC, "f", "I", null, null);
        fn.attrs = new ArrayList<Attribute>();
        fn.attrs.add(new MarkerAttribute("IsrFieldMarker"));
        cn.fields.add(fn);

        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC, "m", "()V", null, null);
        mn.attrs = new ArrayList<Attribute>();
        mn.attrs.add(new MarkerAttribute("IsrMethodMarker"));
        mn.instructions.add(new InsnNode(Opcodes.RETURN));
        mn.maxStack = 0;
        mn.maxLocals = 1;
        cn.methods.add(mn);

        byte[] bytes = write(cn, ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);

        IsrClassFile cf = IsrClassParser.parse(bytes);
        checkEquals(1, cf.getUnknownClassAttributes().size(), "class attribute preserved");
        checkEquals("IsrClassMarker", cf.getUnknownClassAttributes().get(0).getName(),
                "class attribute name");
        checkEquals(1, cf.findField("f").getUnknownAttributes().size(),
                "field attribute preserved");
        checkEquals(1, cf.findMethod("m", "()V").getUnknownAttributes().size(),
                "method attribute preserved");
        checkEquals(3, cf.getUnknownAttributeCount(), "total unknown attributes");

        IsrValidationResult vr = IsrValidator.validate(cf);
        check(!vr.hasErrors(), "preserved unknown attributes are not errors");
        check(vr.warningCount() >= 3, "unknown attributes surfaced as warnings");

        try {
            IsrClassParser.parse(bytes, IsrAttributePolicy.REJECT);
            check(false, "REJECT policy must fail on unknown attributes");
        } catch (IsrClassFormatException expected) {
            check(true, "REJECT policy rejects unknown attributes");
        }
    }

    private static void testInstructionModel() throws Exception {
        ClassNode cn = newClass("isr/gen/Arithmetic");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "compute", "(II)I", null, null);

        LabelNode loopHead = new LabelNode();
        LabelNode loopEnd = new LabelNode();

        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 2));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 3));

        mn.instructions.add(loopHead);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 3));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new JumpInsnNode(Opcodes.IF_ICMPGE, loopEnd));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 2));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 3));
        mn.instructions.add(new InsnNode(Opcodes.IADD));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 2));
        mn.instructions.add(new IincInsnNode(3, 1));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, loopHead));

        mn.instructions.add(loopEnd);
        LabelNode case1 = new LabelNode();
        LabelNode case2 = new LabelNode();
        LabelNode case3 = new LabelNode();
        LabelNode tableDefault = new LabelNode();
        LabelNode afterTable = new LabelNode();
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new TableSwitchInsnNode(1, 3, tableDefault,
                new LabelNode[]{case1, case2, case3}));
        addAddConstant(mn, case1, 10, afterTable);
        addAddConstant(mn, case2, 20, afterTable);
        addAddConstant(mn, case3, 30, afterTable);
        addAddConstant(mn, tableDefault, -1, afterTable);

        mn.instructions.add(afterTable);
        LabelNode keyA = new LabelNode();
        LabelNode keyB = new LabelNode();
        LabelNode lookupDefault = new LabelNode();
        LabelNode afterLookup = new LabelNode();
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new LookupSwitchInsnNode(lookupDefault,
                new int[]{100, 1000}, new LabelNode[]{keyA, keyB}));
        addAddConstant(mn, keyA, 1, afterLookup);
        addAddConstant(mn, keyB, 2, afterLookup);
        mn.instructions.add(lookupDefault);
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, afterLookup));

        mn.instructions.add(afterLookup);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 2));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.maxStack = 4;
        mn.maxLocals = 4;
        cn.methods.add(mn);

        byte[] bytes = write(cn, ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        IsrClassFile cf = IsrClassParser.parse(bytes);

        IsrMethod m = cf.findMethod("compute", "(II)I");
        check(m != null, "compute method parsed");
        check(m.isBciExact(), "BCI stream matches the independent decoder");
        check(m.isStackAvailable(), "stack depths computed");
        check(!m.hasLegacySubroutine(), "no legacy subroutine");

        List<IsrInstruction> ins = m.getInstructions();
        check(ins.size() > 20, "instruction model populated (" + ins.size() + ")");

        boolean increasing = ins.get(0).getBci() == 0;
        for (int i = 1; i < ins.size(); i++) {
            if (ins.get(i).getBci() <= ins.get(i - 1).getBci()) {
                increasing = false;
            }
        }
        check(increasing, "bytecode offsets strictly increase from 0");

        IsrInstruction iinc = findOpcode(ins, Opcodes.IINC);
        check(iinc != null, "IINC decoded");
        checkEquals(3, iinc.getVarIndex(), "IINC local index");
        checkEquals(1, iinc.getIncrement(), "IINC increment");

        IsrInstruction table = findOpcode(ins, Opcodes.TABLESWITCH);
        check(table != null, "TABLESWITCH decoded");
        check(table.getKind() == IsrInstruction.Kind.SWITCH, "TABLESWITCH kind");
        checkEquals(3, table.getSwitchKeys().length, "TABLESWITCH key count");
        checkEquals(3, table.getSwitchTargets().length, "TABLESWITCH target count");
        check(table.getJumpTarget() >= 0, "TABLESWITCH default target known");

        IsrInstruction lookup = findOpcode(ins, Opcodes.LOOKUPSWITCH);
        check(lookup != null, "LOOKUPSWITCH decoded");
        checkEquals(2, lookup.getSwitchKeys().length, "LOOKUPSWITCH key count");

        IsrInstruction ret = findOpcode(ins, Opcodes.IRETURN);
        check(ret != null, "IRETURN decoded");
        checkEquals(IsrInstruction.Kind.RETURN, ret.getKind(), "IRETURN kind");
        checkEquals(1, ret.getStackBefore(), "IRETURN stack before");
        checkEquals(-1, ret.getStackAfter(), "IRETURN has no successor stack");

        IsrInstruction loadA = null;
        for (int i = 0; i < ins.size(); i++) {
            IsrInstruction x = ins.get(i);
            if (x.getOpcode() == Opcodes.ILOAD && x.getVarIndex() == 0) {
                loadA = x;
                break;
            }
        }
        check(loadA != null, "ILOAD 0 present");
        checkEquals(loadA.getStackBefore() + 1, loadA.getStackAfter(),
                "ILOAD pushes one slot");

        Set<Integer> starts = new HashSet<Integer>();
        for (int i = 0; i < ins.size(); i++) {
            starts.add(Integer.valueOf(ins.get(i).getBci()));
        }
        boolean targetsOk = true;
        for (int i = 0; i < ins.size(); i++) {
            IsrInstruction x = ins.get(i);
            int[] targets = x.getSwitchTargets();
            if (targets != null) {
                for (int j = 0; j < targets.length; j++) {
                    if (!starts.contains(Integer.valueOf(targets[j]))) {
                        targetsOk = false;
                    }
                }
            }
            if ((x.getKind() == IsrInstruction.Kind.CONDITIONAL
                    || x.getKind() == IsrInstruction.Kind.GOTO)
                    && !starts.contains(Integer.valueOf(x.getJumpTarget()))) {
                targetsOk = false;
            }
        }
        check(targetsOk, "all branch targets are instruction boundaries");

        IsrValidationResult vr = IsrValidator.validate(cf);
        check(!vr.hasErrors(), "validator reports no errors: " + vr.summary());
        if (vr.hasErrors()) {
            System.out.println(vr);
        }
    }

    private static void testWideLocals() throws Exception {
        ClassNode cn = newClass("isr/gen/WideLocals");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "wide", "(I)V", null, null);
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 300));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 300));
        mn.instructions.add(new InsnNode(Opcodes.POP));
        mn.instructions.add(new InsnNode(Opcodes.RETURN));
        mn.maxStack = 1;
        mn.maxLocals = 301;
        cn.methods.add(mn);

        byte[] bytes = write(cn, ClassWriter.COMPUTE_MAXS);
        IsrClassFile cf = IsrClassParser.parse(bytes);
        IsrMethod m = cf.findMethod("wide", "(I)V");
        check(m.isBciExact(), "wide method BCI exact");
        checkEquals(5, m.getInstructions().size(), "wide method instruction count");

        IsrInstruction store = m.getInstructions().get(1);
        checkEquals(Opcodes.ISTORE, store.getOpcode(), "wide istore opcode");
        checkEquals(300, store.getVarIndex(), "wide istore local index");

        IsrValidationResult vr = IsrValidator.validate(cf);
        check(!vr.hasErrors(), "wide locals pass validation: " + vr.summary());
    }

    private static void testTryCatchAndDebugInfo() throws Exception {
        ClassNode cn = newClass("isr/gen/Guarded");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "div", "(II)I", null, null);

        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();

        mn.instructions.add(start);
        mn.instructions.add(new LineNumberNode(100, start));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IDIV));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(end);
        mn.instructions.add(handler);
        mn.instructions.add(new LineNumberNode(101, handler));
        mn.instructions.add(new InsnNode(Opcodes.POP));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_M1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));

        mn.tryCatchBlocks = new ArrayList<TryCatchBlockNode>();
        mn.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler,
                "java/lang/ArithmeticException"));
        mn.maxStack = 2;
        mn.maxLocals = 2;
        cn.methods.add(mn);

        byte[] bytes = write(cn, ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        IsrClassFile cf = IsrClassParser.parse(bytes);
        IsrMethod m = cf.findMethod("div", "(II)I");

        checkEquals(1, m.getExceptionTable().size(), "one exception table entry");
        IsrMethod.TryCatch t = m.getExceptionTable().get(0);
        checkEquals("java/lang/ArithmeticException", t.getType(), "handler type");
        check(t.getStartBci() >= 0 && t.getStartBci() < t.getEndBci(),
                "protected range ordered");
        check(t.getEndBci() <= m.getCodeLength(), "protected range inside code");
        check(t.getHandlerBci() >= 0, "handler BCI resolved");

        check(!m.getLineNumbers().isEmpty(), "LineNumberTable preserved");
        boolean line100 = false;
        for (int i = 0; i < m.getLineNumbers().size(); i++) {
            if (m.getLineNumbers().get(i).getLine() == 100
                    && m.getLineNumbers().get(i).getBci() == t.getStartBci()) {
                line100 = true;
            }
        }
        check(line100, "line 100 mapped to the try start");

        IsrValidationResult vr = IsrValidator.validate(cf);
        check(!vr.hasErrors(), "try/catch validates: " + vr.summary());
    }

    private static void testInvokedynamic() throws Exception {
        ClassNode cn = newClass("isr/gen/Indy");
        MethodNode body = new MethodNode(Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC,
                "lambdaBody", "()V", null, null);
        body.instructions.add(new InsnNode(Opcodes.RETURN));
        body.maxStack = 0;
        body.maxLocals = 0;
        cn.methods.add(body);

        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "make", "()Ljava/lang/Runnable;", null, null);
        Handle bsm = new Handle(Opcodes.H_INVOKESTATIC,
                "java/lang/invoke/LambdaMetafactory", "metafactory",
                "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                        + "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodType;"
                        + "Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)"
                        + "Ljava/lang/invoke/CallSite;",
                false);
        Handle impl = new Handle(Opcodes.H_INVOKESTATIC, cn.name,
                "lambdaBody", "()V", false);
        mn.instructions.add(new InvokeDynamicInsnNode("run",
                "()Ljava/lang/Runnable;", bsm, Type.getType("()V"), impl,
                Type.getType("()V")));
        mn.instructions.add(new InsnNode(Opcodes.ARETURN));
        mn.maxStack = 1;
        mn.maxLocals = 0;
        cn.methods.add(mn);

        byte[] bytes = write(cn, ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        IsrClassFile cf = IsrClassParser.parse(bytes);
        IsrMethod m = cf.findMethod("make", "()Ljava/lang/Runnable;");
        check(m.isBciExact(), "invokedynamic method BCI exact");

        IsrInstruction indy = findOpcode(m.getInstructions(), Opcodes.INVOKEDYNAMIC);
        check(indy != null, "invokedynamic decoded");
        check(indy.getIndyBootstrap() != null, "bootstrap handle captured");
        checkEquals("run", indy.getName(), "invokedynamic call-site name");

        IsrValidationResult vr = IsrValidator.validate(cf);
        check(!vr.hasErrors(), "invokedynamic validates: " + vr.summary());
    }

    private static void testLegacySubroutine() throws Exception {
        ClassNode cn = newClass("isr/gen/Legacy");
        cn.version = 49; // Java 5: frames not required, JSR/RET allowed

        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "legacy", "()V", null, null);
        LabelNode subroutine = new LabelNode();
        LabelNode end = new LabelNode();
        mn.instructions.add(new JumpInsnNode(Opcodes.JSR, subroutine));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, end));
        mn.instructions.add(subroutine);
        mn.instructions.add(new VarInsnNode(Opcodes.ASTORE, 0));
        mn.instructions.add(new VarInsnNode(Opcodes.RET, 0));
        mn.instructions.add(end);
        mn.instructions.add(new InsnNode(Opcodes.RETURN));
        mn.maxStack = 1;
        mn.maxLocals = 1;
        cn.methods.add(mn);

        byte[] bytes = write(cn, ClassWriter.COMPUTE_MAXS);
        IsrClassFile cf = IsrClassParser.parse(bytes);
        IsrMethod m = cf.findMethod("legacy", "()V");

        check(m.hasLegacySubroutine(), "JSR/RET detected");
        check(m.isBciExact(), "legacy method BCI exact");
        check(!m.isStackAvailable(), "stack depths unavailable for JSR/RET");

        IsrInstruction jsr = findOpcode(m.getInstructions(), Opcodes.JSR);
        check(jsr != null, "JSR decoded");
        check(jsr.getKind() == IsrInstruction.Kind.GOTO, "JSR classified as branch");

        IsrValidationResult vr = IsrValidator.validate(cf);
        check(!vr.hasErrors(), "legacy method does not produce errors: " + vr.summary());
        boolean skipped = false;
        for (int i = 0; i < vr.getIssues().size(); i++) {
            if ("ASM_VERIFY_SKIPPED".equals(vr.getIssues().get(i).getCode())) {
                skipped = true;
            }
        }
        check(skipped, "ASM verification explicitly skipped for legacy code");
    }

    private static void testCorruptedInput() throws Exception {
        ClassNode cn = newClass("isr/gen/Corrupt");
        byte[] valid = write(cn, ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);

        try {
            IsrClassParser.parse(Arrays.copyOf(valid, valid.length - 8));
            check(false, "truncated class must be rejected");
        } catch (IsrClassFormatException expected) {
            check(true, "truncated class rejected");
        }

        byte[] badMagic = valid.clone();
        badMagic[0] = (byte) 0xCA;
        badMagic[1] = (byte) 0xFE;
        badMagic[2] = (byte) 0xBA;
        badMagic[3] = (byte) 0xBE;
        badMagic[4] = 0;
        try {
            IsrClassParser.parse(new byte[]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10});
            check(false, "bad magic must be rejected");
        } catch (IsrClassFormatException expected) {
            check(true, "bad magic rejected");
        }

        byte[] future = valid.clone();
        future[6] = 0;
        future[7] = 70;
        try {
            IsrClassParser.parse(future);
            check(false, "major 70 must be rejected by the parser");
        } catch (IsrClassFormatException expected) {
            check(true, "major 70 rejected by version gate");
        }
    }

    private static void testJavacCompiledClass() throws Exception {
        InputStream in = IsrSelfTest.class.getResourceAsStream("IsrSelfTest.class");
        check(in != null, "self class resource available");
        if (in == null) {
            return;
        }
        byte[] bytes = readAll(in);
        check(bytes.length > 1000, "self class is non-trivial (" + bytes.length + " bytes)");

        IsrClassFile cf = IsrClassParser.parse(bytes);
        checkEquals("com/kbox/isr/frontend/IsrSelfTest", cf.getName(), "self class name");
        checkEquals("java/lang/Object", cf.getSuperName(), "self super class");
        check(cf.getMajor() >= 52, "self class major >= 52");
        check(cf.getMethods().size() >= 10, "self class method count ("
                + cf.getMethods().size() + ")");
        check(cf.getTotalInstructionCount() > 200, "self class instruction count ("
                + cf.getTotalInstructionCount() + ")");
        check(cf.isAllBciExact(), "every javac method has exact BCIs");

        boolean sawInvokeVirtual = false;
        boolean sawBranches = false;
        for (int i = 0; i < cf.getMethods().size(); i++) {
            IsrMethod m = cf.getMethods().get(i);
            if (!m.hasCode()) {
                continue;
            }
            check(m.isBciExact(), "BCI exact for " + m.getName() + m.getDescriptor());
            List<IsrInstruction> ins = m.getInstructions();
            for (int j = 0; j < ins.size(); j++) {
                int op = ins.get(j).getOpcode();
                if (op == Opcodes.INVOKEVIRTUAL || op == Opcodes.INVOKESTATIC) {
                    sawInvokeVirtual = true;
                }
                if (ins.get(j).getKind() == IsrInstruction.Kind.CONDITIONAL) {
                    sawBranches = true;
                }
            }
        }
        check(sawInvokeVirtual, "javac class contains invocations");
        check(sawBranches, "javac class contains conditional branches");

        IsrValidationResult vr = IsrValidator.validate(cf);
        check(!vr.hasErrors(), "javac class validates: " + vr.summary());
        if (vr.hasErrors()) {
            System.out.println(vr);
        }
    }

    /**
     * Minimal custom attribute used to prove that unknown attributes survive a
     * round trip. ASM's default {@code Attribute.write} returns {@code null},
     * which makes {@code ClassWriter.toByteArray()} fail, so the payload is
     * emitted explicitly as an empty {@link ByteVector}.
     */
    private static final class MarkerAttribute extends Attribute {

        MarkerAttribute(String type) {
            super(type);
        }

        @Override
        protected ByteVector write(ClassWriter classWriter, byte[] code,
                                   int codeLength, int maxStack, int maxLocals) {
            return new ByteVector();
        }
    }

    // ------------------------------------------------------------------
    // Class generation helpers
    // ------------------------------------------------------------------

    private static ClassNode newClass(String internalName) {
        ClassNode cn = new ClassNode();
        cn.version = 52;
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        cn.name = internalName;
        cn.superName = "java/lang/Object";
        cn.interfaces = new ArrayList<String>();
        return cn;
    }

    private static byte[] write(ClassNode cn, int flags) {
        ClassWriter cw = new ClassWriter(flags);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static void addAddConstant(MethodNode mn, LabelNode label,
                                       int delta, LabelNode after) {
        mn.instructions.add(label);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 2));
        if (delta >= -1 && delta <= 5) {
            mn.instructions.add(new InsnNode(Opcodes.ICONST_0 + delta));
        } else {
            mn.instructions.add(new org.objectweb.asm.tree.IntInsnNode(
                    Opcodes.BIPUSH, delta));
        }
        mn.instructions.add(new InsnNode(Opcodes.IADD));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 2));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, after));
    }

    private static IsrInstruction findOpcode(List<IsrInstruction> instructions, int opcode) {
        for (int i = 0; i < instructions.size(); i++) {
            if (instructions.get(i).getOpcode() == opcode) {
                return instructions.get(i);
            }
        }
        return null;
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        in.close();
        return out.toByteArray();
    }

    // ------------------------------------------------------------------
    // Assertions
    // ------------------------------------------------------------------

    private interface Body {
        void run() throws Exception;
    }

    private static void run(String name, Body body) {
        try {
            body.run();
        } catch (Throwable t) {
            failCount++;
            System.out.println("[FAIL] " + name + " threw " + t);
            t.printStackTrace(System.out);
        }
    }

    private static void check(boolean ok, String what) {
        if (ok) {
            passCount++;
            System.out.println("[PASS] " + what);
        } else {
            failCount++;
            System.out.println("[FAIL] " + what);
        }
    }

    private static void checkEquals(long expected, long actual, String what) {
        check(expected == actual, what + " (expected=" + expected + ", actual=" + actual + ")");
    }

    private static void checkEquals(Object expected, Object actual, String what) {
        boolean ok = expected == null ? actual == null : expected.equals(actual);
        check(ok, what + " (expected=" + expected + ", actual=" + actual + ")");
    }
}
