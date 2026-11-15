package com.kbox.isr.analysis;

import com.kbox.isr.analysis.cfg.BasicBlock;
import com.kbox.isr.analysis.cfg.CfgEdge;
import com.kbox.isr.analysis.cfg.ControlFlowGraph;
import com.kbox.isr.analysis.cfg.Dominators;
import com.kbox.isr.analysis.effect.EffectIr;
import com.kbox.isr.analysis.effect.EffectKind;
import com.kbox.isr.analysis.effect.EffectSite;
import com.kbox.isr.analysis.effect.SideEffectClass;
import com.kbox.isr.analysis.identity.AliasAnalysis;
import com.kbox.isr.analysis.identity.AllocationSite;
import com.kbox.isr.analysis.identity.EscapeState;
import com.kbox.isr.analysis.identity.IdentityIr;
import com.kbox.isr.analysis.identity.IdentityOperation;
import com.kbox.isr.analysis.type.IsrType;
import com.kbox.isr.analysis.type.Nullability;
import com.kbox.isr.analysis.type.TypeHierarchy;
import com.kbox.isr.analysis.type.TypeIr;
import com.kbox.isr.frontend.IsrClassFile;
import com.kbox.isr.frontend.IsrClassParser;
import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * P2 self-test for the multi-IR semantic foundation.
 *
 * <p>No JUnit: every check prints [PASS] / [FAIL] and the process exits with
 * code 1 when anything fails. Inputs are ASM-generated classes plus the real
 * javac-compiled class of this test, so the evidence does not depend on
 * pre-built artifacts.</p>
 */
public final class IsrAnalysisSelfTest {

    private static int passCount;
    private static int failCount;

    public static void main(String[] args) {
        run("type-descriptors", new Body() {
            public void run() throws Exception {
                testTypeDescriptors();
            }
        });
        run("cfg-linear", new Body() {
            public void run() throws Exception {
                testCfgLinear();
            }
        });
        run("cfg-branch-switch-loop", new Body() {
            public void run() throws Exception {
                testCfgBranchSwitchLoop();
            }
        });
        run("cfg-try-catch", new Body() {
            public void run() throws Exception {
                testCfgTryCatch();
            }
        });
        run("cfg-legacy", new Body() {
            public void run() throws Exception {
                testCfgLegacy();
            }
        });
        run("type-ir", new Body() {
            public void run() throws Exception {
                testTypeIr();
            }
        });
        run("type-hierarchy", new Body() {
            public void run() throws Exception {
                testTypeHierarchy();
            }
        });
        run("effect-ir", new Body() {
            public void run() throws Exception {
                testEffectIr();
            }
        });
        run("identity-ir", new Body() {
            public void run() throws Exception {
                testIdentityIr();
            }
        });
        run("alias-analysis", new Body() {
            public void run() throws Exception {
                testAliasAnalysis();
            }
        });
        run("multi-ir-link", new Body() {
            public void run() throws Exception {
                testMultiIrLink();
            }
        });
        run("javac-class", new Body() {
            public void run() throws Exception {
                testJavacCompiledClass();
            }
        });

        System.out.println();
        System.out.println("ISR-X P2 SelfTest: PASS=" + passCount + " FAIL=" + failCount);
        if (failCount > 0) {
            System.exit(1);
        }
    }

    // ------------------------------------------------------------------
    // Type IR
    // ------------------------------------------------------------------

    private static void testTypeDescriptors() {
        check(IsrType.parse("I").getSort() == IsrType.Sort.INT, "I is INT");
        checkEquals(1, IsrType.parse("I").getSlots(), "int occupies one slot");
        checkEquals(2, IsrType.parse("J").getSlots(), "long occupies two slots");
        checkEquals(2, IsrType.parse("D").getSlots(), "double occupies two slots");
        check(IsrType.parse("V").isVoid(), "V is void");
        check(IsrType.parse("Ljava/lang/String;").isObject(), "object descriptor");
        checkEquals("java/lang/String",
                IsrType.parse("Ljava/lang/String;").getInternalName(), "internal name");

        IsrType array = IsrType.parse("[[I");
        check(array.isArray(), "[[I is an array");
        checkEquals(2, array.getDimensions(), "array dimensions");
        check(array.getComponentType().equals(IsrType.parse("[I")),
                "component of [[I is [I");
        check(array.getComponentType().getComponentType().equals(IsrType.INT),
                "innermost component is int");
        check(IsrType.arrayOf(IsrType.LONG).equals(IsrType.parse("[J")),
                "arrayOf(long)");

        check(IsrType.parse("Q").isUnknown(), "unknown descriptor sort");
        check(IsrType.parse("II").isUnknown(), "trailing garbage rejected");
        check(IsrType.parse("LnoSemicolon").isUnknown(), "missing semicolon rejected");
        check(IsrType.parse("[").isUnknown(), "bare array marker rejected");

        IsrType.MethodDescriptor md =
                IsrType.parseMethodDescriptor("(ILjava/lang/String;[J)Z");
        check(md.isValid(), "method descriptor parses");
        checkEquals(3, md.getParameterTypes().size(), "three parameters");
        checkEquals(3, md.getParameterSlots(), "parameter slots");
        check(md.getParameterTypes().get(0).equals(IsrType.INT), "first parameter int");
        check(md.getParameterTypes().get(1).isObject(), "second parameter object");
        check(md.getParameterTypes().get(2).equals(IsrType.parse("[J")),
                "third parameter long[]");
        check(md.getReturnType().equals(IsrType.BOOLEAN), "boolean return");
        check(!IsrType.parseMethodDescriptor("(I").isValid(),
                "unterminated method descriptor rejected");
        check(!IsrType.parseMethodDescriptor("()").isValid(),
                "missing return descriptor rejected");
    }

    private static void testTypeIr() throws Exception {
        ClassNode cn = newClass("isr/gen/TypeHolder");
        FieldNode list = new FieldNode(Opcodes.ACC_PUBLIC, "names",
                "Ljava/util/List;", "Ljava/util/List<Ljava/lang/String;>;", null);
        cn.fields.add(list);
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC, "count", "I", null, null));

        MethodNode make = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "make", "()Ljava/lang/Object;", null, null);
        make.instructions.add(new org.objectweb.asm.tree.TypeInsnNode(
                Opcodes.NEW, "java/lang/Object"));
        make.instructions.add(new InsnNode(Opcodes.DUP));
        make.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                "java/lang/Object", "<init>", "()V", false));
        make.instructions.add(new InsnNode(Opcodes.ARETURN));
        cn.methods.add(make);

        MethodNode none = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "none", "()Ljava/lang/Object;", null, null);
        none.instructions.add(new InsnNode(Opcodes.ACONST_NULL));
        none.instructions.add(new InsnNode(Opcodes.ARETURN));
        cn.methods.add(none);

        IsrClassFile cf = IsrClassParser.parse(
                write(cn, ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS));
        TypeIr typeIr = TypeIr.build(cf);

        checkEquals(0, typeIr.getUnknownTypeCount(), "no unknown descriptors");
        check(typeIr.findField("names").getType().getInternalName()
                .equals("java/util/List"), "field type is erased java/util/List");
        check(typeIr.findField("names").getGenericSignature() != null
                && typeIr.findField("names").getGenericSignature().contains("<"),
                "generic signature kept separately");
        check(typeIr.findField("count").getType().equals(IsrType.INT),
                "int field type");

        TypeIr.MethodType makeType =
                typeIr.findMethod("make", "()Ljava/lang/Object;");
        check(makeType != null, "method type found");
        check(makeType.getReturnType().getInternalName().equals("java/lang/Object"),
                "erased return type");
        check(makeType.getParameterTypes().isEmpty(), "no parameters");

        IsrMethod makeMethod = cf.findMethod("make", "()Ljava/lang/Object;");
        int newBci = -1;
        for (int i = 0; i < makeMethod.getInstructions().size(); i++) {
            if (makeMethod.getInstructions().get(i).getOpcode() == Opcodes.NEW) {
                newBci = makeMethod.getInstructions().get(i).getBci();
            }
        }
        TypeIr.NullabilityEvidence newEvidence = makeType.findNullabilityEvidence(newBci);
        check(newEvidence != null, "allocation produces nullability evidence");
        check(newEvidence != null
                        && newEvidence.getNullability() == Nullability.NON_NULL,
                "new object is NON_NULL");

        TypeIr.MethodType noneType =
                typeIr.findMethod("none", "()Ljava/lang/Object;");
        IsrMethod noneMethod = cf.findMethod("none", "()Ljava/lang/Object;");
        int nullBci = noneMethod.getInstructions().get(0).getBci();
        TypeIr.NullabilityEvidence nullEvidence = noneType.findNullabilityEvidence(nullBci);
        check(nullEvidence != null
                        && nullEvidence.getNullability() == Nullability.NULL,
                "aconst_null is NULL");
        check(Nullability.NON_NULL.join(Nullability.NULL) == Nullability.UNKNOWN,
                "join of contradicting facts is UNKNOWN");
    }

    private static void testTypeHierarchy() {
        TypeHierarchy hierarchy = new TypeHierarchy.Builder()
                .add("isr/gen/A", "java/lang/Object",
                        new ArrayList<String>())
                .add("isr/gen/B", "isr/gen/A", new ArrayList<String>())
                .add("isr/gen/I", "java/lang/Object", new ArrayList<String>())
                .add("isr/gen/C", "isr/gen/B",
                        new ArrayList<String>() {{ add("isr/gen/I"); }})
                .build();

        checkEquals(5, hierarchy.getKnownTypeCount(), "known type count");
        check(hierarchy.isSubtype("isr/gen/C", "isr/gen/A")
                == TypeHierarchy.Relation.SUBTYPE, "C <: A");
        check(hierarchy.isSubtype("isr/gen/C", "isr/gen/I")
                == TypeHierarchy.Relation.SUBTYPE, "C <: I");
        check(hierarchy.isSubtype("isr/gen/C", "java/lang/Object")
                == TypeHierarchy.Relation.SUBTYPE, "C <: Object");
        check(hierarchy.isSubtype("isr/gen/A", "isr/gen/C")
                == TypeHierarchy.Relation.NOT_SUBTYPE, "A not <: C");
        check(hierarchy.isSubtype("isr/gen/A", "java/lang/String")
                == TypeHierarchy.Relation.NOT_SUBTYPE, "A not <: String");
        check(hierarchy.isSubtype("java/lang/String", "isr/gen/A")
                == TypeHierarchy.Relation.UNKNOWN, "external subtype question is UNKNOWN");
        check(hierarchy.isSubtype("isr/gen/C", "isr/gen/B")
                == TypeHierarchy.Relation.SUBTYPE, "C <: B");
        checkEquals("isr/gen/A", hierarchy.getSuperName("isr/gen/B"), "super of B");
    }

    // ------------------------------------------------------------------
    // CFG
    // ------------------------------------------------------------------

    private static void testCfgLinear() throws Exception {
        ClassNode cn = newClass("isr/gen/cfg/Linear");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "add", "(II)I", null, null);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IADD));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "add", "(II)I");
        ControlFlowGraph cfg = ControlFlowGraph.build(method);
        check(cfg.getStatus() == ControlFlowGraph.Status.OK, "linear CFG is OK");
        check(cfg.isUsable(), "linear CFG usable");
        checkEquals(1, cfg.getBlockCount(), "one block");
        checkEquals(0, cfg.getEdgeCount(), "no edges");
        checkEquals(4, cfg.getInstructionCount(), "instruction count");
        checkEquals(0, cfg.getEntryBlock().getStartBci(), "entry at BCI 0");
        check(cfg.getProblems().isEmpty(), "no problems: " + cfg.getProblems());
        checkEquals(4, cfg.getEntryBlock().getInstructionCount(), "block coverage");
        check(!cfg.hasLoop(), "no loop");

        Dominators dominators = Dominators.compute(cfg);
        checkEquals(1, dominators.getReachableBlockCount(), "one reachable block");
        checkEquals(0, dominators.getImmediateDominator(0), "entry dominates itself");
        check(dominators.dominates(0, 0), "reflexive dominance");
        check(!dominators.dominates(0, 1), "no phantom block dominates");
    }

    private static void testCfgBranchSwitchLoop() throws Exception {
        ClassNode cn = newClass("isr/gen/cfg/Branchy");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "f", "(II)I", null, null);

        LabelNode loopHead = new LabelNode();
        LabelNode loopEnd = new LabelNode();
        LabelNode case1 = new LabelNode();
        LabelNode case2 = new LabelNode();
        LabelNode dflt = new LabelNode();
        LabelNode afterSwitch = new LabelNode();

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
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new TableSwitchInsnNode(1, 2, dflt,
                new LabelNode[]{case1, case2}));
        mn.instructions.add(case1);
        mn.instructions.add(new IincInsnNode(2, 10));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, afterSwitch));
        mn.instructions.add(case2);
        mn.instructions.add(new IincInsnNode(2, 20));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, afterSwitch));
        mn.instructions.add(dflt);
        mn.instructions.add(new IincInsnNode(2, -1));
        mn.instructions.add(afterSwitch);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 2));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "f", "(II)I");
        ControlFlowGraph cfg = ControlFlowGraph.build(method);
        check(cfg.getStatus() == ControlFlowGraph.Status.OK, "branchy CFG is OK");
        check(cfg.getProblems().isEmpty(), "no problems: " + cfg.getProblems());
        check(cfg.getBlockCount() >= 5, "at least five blocks: "
                + cfg.getBlockCount());
        check(cfg.hasLoop(), "loop detected");
        check(!cfg.getLoopHeaderBlockIds().isEmpty(), "loop header present");
        checkEquals(1, countEdges(cfg, CfgEdge.Kind.CONDITIONAL_TAKEN),
                "one taken conditional edge? " + cfg.getEdges());
        checkEquals(1, countEdges(cfg, CfgEdge.Kind.CONDITIONAL_NOT_TAKEN),
                "one not-taken edge");
        checkEquals(2, countEdges(cfg, CfgEdge.Kind.SWITCH_CASE), "two switch cases");
        checkEquals(1, countEdges(cfg, CfgEdge.Kind.SWITCH_DEFAULT), "one default");
        // loop back edge + two switch-arm jumps to the join point
        checkEquals(3, countEdges(cfg, CfgEdge.Kind.GOTO), "three goto edges");

        int covered = 0;
        for (int i = 0; i < cfg.getBlockCount(); i++) {
            covered += cfg.getBlocks().get(i).getInstructionCount();
        }
        checkEquals(method.getInstructions().size(), covered, "full block coverage");

        Dominators dominators = Dominators.compute(cfg);
        checkEquals(cfg.getBlockCount(), dominators.getReachableBlockCount(),
                "all blocks reachable");
        boolean entryDominatesAll = true;
        for (int i = 0; i < cfg.getBlockCount(); i++) {
            if (!dominators.dominates(0, cfg.getBlocks().get(i).getId())) {
                entryDominatesAll = false;
            }
        }
        check(entryDominatesAll, "entry dominates every block");
        check(cfg.getBlockAtBci(0) != null, "BCI 0 maps to a block");
        check(cfg.getBlockAtBci(-1) == null, "negative BCI maps to nothing");
        check(cfg.getBlockAtBci(method.getCodeLength() + 5) == null,
                "out-of-range BCI maps to nothing");
    }

    private static void testCfgTryCatch() throws Exception {
        ClassNode cn = newClass("isr/gen/cfg/Guarded");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "div", "(II)I", null, null);
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();

        mn.instructions.add(start);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IDIV));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(end);
        mn.instructions.add(handler);
        mn.instructions.add(new InsnNode(Opcodes.POP));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_M1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.tryCatchBlocks = new ArrayList<TryCatchBlockNode>();
        mn.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler,
                "java/lang/ArithmeticException"));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "div", "(II)I");
        ControlFlowGraph cfg = ControlFlowGraph.build(method);
        check(cfg.getStatus() == ControlFlowGraph.Status.OK, "try/catch CFG is OK");
        checkEquals(1, countEdges(cfg, CfgEdge.Kind.EXCEPTION), "one exception edge");

        CfgEdge exceptionEdge = null;
        for (int i = 0; i < cfg.getEdges().size(); i++) {
            if (cfg.getEdges().get(i).getKind() == CfgEdge.Kind.EXCEPTION) {
                exceptionEdge = cfg.getEdges().get(i);
            }
        }
        check(exceptionEdge != null, "exception edge found");
        if (exceptionEdge != null) {
            checkEquals("java/lang/ArithmeticException",
                    exceptionEdge.getExceptionType(), "handler type");
            check(exceptionEdge.isWholeBlockProtected(), "whole block protected");
            BasicBlock handlerBlock = cfg.getBlockByStartBci(
                    method.getExceptionTable().get(0).getHandlerBci());
            check(handlerBlock != null, "handler block resolved");
            checkEquals(handlerBlock.getId(), exceptionEdge.getTargetBlockId(),
                    "exception edge targets the handler block");
            check(exceptionEdge.getTryStartBci()
                            == method.getExceptionTable().get(0).getStartBci(),
                    "protected range start preserved");
        }
    }

    private static void testCfgLegacy() throws Exception {
        ClassNode cn = newClass("isr/gen/cfg/Legacy");
        cn.version = 49;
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

        // JSR/RET cannot be written with COMPUTE_FRAMES, so max values are
        // supplied explicitly and frames are left to the Java 5 verifier.
        IsrMethod method = parseMethod(cn, "legacy", "()V", ClassWriter.COMPUTE_MAXS);
        ControlFlowGraph cfg = ControlFlowGraph.build(method);
        check(cfg.getStatus() == ControlFlowGraph.Status.LEGACY_SUBROUTINE,
                "legacy status reported");
        check(cfg.isUsable(), "legacy graph still usable with documented limits");
        check(!cfg.getProblems().isEmpty(), "legacy limitation recorded");
        check(cfg.getBlockCount() >= 2, "legacy blocks built");
    }

    // ------------------------------------------------------------------
    // Effect IR / Identity IR
    // ------------------------------------------------------------------

    private static void testEffectIr() throws Exception {
        IsrClassFile cf = effectsClass();
        IsrMethod method = cf.findMethod("run", "([Ljava/lang/Object;)V");
        EffectIr effects = EffectIr.build(method);

        checkEquals(14, effects.getSiteCount(), "effect site count: "
                + effects.getSites());
        checkEquals(3, effects.getCount(EffectKind.ALLOCATION), "three allocations");
        checkEquals(3, effects.getCount(EffectKind.SPECIAL_CALL),
                "three constructor calls");
        checkEquals(1, effects.getCount(EffectKind.STATIC_CALL), "identityHashCode call");
        checkEquals(1, effects.getCount(EffectKind.VIRTUAL_CALL), "println call");
        checkEquals(1, effects.getCount(EffectKind.ARRAY_READ), "one array read");
        checkEquals(1, effects.getCount(EffectKind.STATIC_FIELD_READ), "one static read");
        checkEquals(2, effects.getCount(EffectKind.STATIC_FIELD_WRITE), "two static writes");
        checkEquals(1, effects.getCount(EffectKind.MONITOR_ENTER), "one monitorenter");
        checkEquals(1, effects.getCount(EffectKind.MONITOR_EXIT), "one monitorexit");

        EffectSite println = null;
        EffectSite identityHash = null;
        for (int i = 0; i < effects.getSites().size(); i++) {
            EffectSite site = effects.getSites().get(i);
            if ("println".equals(site.getName())) {
                println = site;
            }
            if ("identityHashCode".equals(site.getName())) {
                identityHash = site;
            }
        }
        check(println != null, "println site present");
        if (println != null) {
            check(println.isHeuristic(), "println classified heuristically");
            check(println.getDomain() == EffectSite.HeuristicDomain.IO,
                    "println domain is IO");
            check(println.getSideEffectClass() == SideEffectClass.IO,
                    "println side-effect class is IO");
        }
        check(identityHash != null, "identityHashCode site present");
        if (identityHash != null) {
            check(identityHash.getSideEffectClass() == SideEffectClass.GLOBAL_STATE,
                    "identityHashCode classified as global state");
            check(!identityHash.isHeuristic(), "identityHashCode needs no heuristic");
        }

        List<EffectSite> writes = effects.getSitesOfKind(EffectKind.STATIC_FIELD_WRITE);
        checkEquals(2, writes.size(), "two static writes");
        check(!writes.get(1).getOrderingDependencies().isEmpty(),
                "second static write ordered after the first");
        checkEquals(writes.get(0).getId(),
                writes.get(1).getOrderingDependencies().get(0).intValue(),
                "ordering dependency points at the first write");

        boolean monitorSync = false;
        for (int i = 0; i < effects.getSites().size(); i++) {
            EffectSite site = effects.getSites().get(i);
            if (site.getKind() == EffectKind.MONITOR_ENTER) {
                monitorSync = site.getSideEffectClass() == SideEffectClass.SYNCHRONIZATION;
            }
        }
        check(monitorSync, "monitor effects classified as synchronization");

        boolean increasing = true;
        for (int i = 1; i < effects.getSites().size(); i++) {
            if (effects.getSites().get(i).getOrder() <= effects.getSites().get(i - 1).getOrder()
                    || effects.getSites().get(i).getBci()
                    <= effects.getSites().get(i - 1).getBci()) {
                increasing = false;
            }
        }
        check(increasing, "effect order follows bytecode order");
        check(effects.getThrowingSiteCount() > 0, "throwing sites reported");
        check(effects.findSite(writes.get(0).getBci()) != null, "site lookup by BCI");
    }

    private static void testIdentityIr() throws Exception {
        IsrClassFile cf = effectsClass();
        IsrMethod method = cf.findMethod("run", "([Ljava/lang/Object;)V");
        ControlFlowGraph cfg = ControlFlowGraph.build(method);
        IdentityIr identity = IdentityIr.build(method, cfg);

        checkEquals(3, identity.getAllocationCount(), "three allocations");
        check(identity.getOperations().size() >= 6, "identity operations recorded: "
                + identity.getOperations().size());
        check(identity.isIdentitySensitive(), "method is identity sensitive");
        check(identity.findOperation(IdentityOperation.Kind.REFERENCE_COMPARE) != null,
                "reference comparison detected");
        check(identity.findOperation(IdentityOperation.Kind.IDENTITY_HASH_CODE) != null,
                "identityHashCode detected");
        check(identity.findOperation(IdentityOperation.Kind.IDENTITY_MAP) != null,
                "IdentityHashMap detected");
        check(identity.findOperation(IdentityOperation.Kind.WEAK_REFERENCE) != null,
                "WeakReference detected");
        check(identity.findOperation(IdentityOperation.Kind.MONITOR_ENTER) != null,
                "monitorenter detected");
        check(identity.findOperation(IdentityOperation.Kind.MONITOR_EXIT) != null,
                "monitorexit detected");
        check(identity.getEscapeResult().hasPublishingSink(),
                "method publishes references");
        checkEquals(0, identity.getProvenNonEscapingAllocationCount(),
                "no allocation proven non-escaping in this method");

        AllocationSite first = identity.getAllocations().get(0);
        checkEquals("java/lang/Object", first.getType().getInternalName(),
                "allocation static type");
        check(first.getEscapeState() == EscapeState.UNKNOWN,
                "conservative escape answer is UNKNOWN");
        check(first.getBlockId() >= 0, "allocation attributed to a block");

        // Local-only allocation: no publishing instruction at all.
        ClassNode cn = newClass("isr/gen/NoEscape");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "sum", "(I)I", null, null);
        LabelNode loop = new LabelNode();
        LabelNode end = new LabelNode();
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT));
        mn.instructions.add(new VarInsnNode(Opcodes.ASTORE, 1));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 2));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 3));
        mn.instructions.add(loop);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 3));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new JumpInsnNode(Opcodes.IF_ICMPGE, end));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 2));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 3));
        mn.instructions.add(new InsnNode(Opcodes.IALOAD));
        mn.instructions.add(new InsnNode(Opcodes.IADD));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 2));
        mn.instructions.add(new IincInsnNode(3, 1));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, loop));
        mn.instructions.add(end);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 2));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);

        IsrMethod local = parseMethod(cn, "sum", "(I)I");
        ControlFlowGraph localCfg = ControlFlowGraph.build(local);
        IdentityIr localIr = IdentityIr.build(local, localCfg);
        checkEquals(1, localIr.getAllocationCount(), "array allocation found");
        check(localIr.getAllocations().get(0).getEscapeState() == EscapeState.NO_ESCAPE,
                "local array provably does not escape");
        check(localIr.getAllocations().get(0).getLifetime()
                        == AllocationSite.LifetimeScope.METHOD,
                "multi-block local lifetime is METHOD");
        checkEquals(1, localIr.getAllocations().get(0).getType().getDimensions(),
                "int[] allocation type");
        check(!localIr.isIdentitySensitive(), "no identity operation in the loop");
        check(!localCfg.hasLoop() ? false : true, "loop lifecycle sanity");
    }

    private static void testAliasAnalysis() throws Exception {
        IsrClassFile cf = effectsClass();
        IsrMethod method = cf.findMethod("run", "([Ljava/lang/Object;)V");

        List<IsrInstruction> allocations = new ArrayList<IsrInstruction>();
        IsrInstruction aconstNull = null;
        IsrInstruction aloadParam = null;
        for (int i = 0; i < method.getInstructions().size(); i++) {
            IsrInstruction ins = method.getInstructions().get(i);
            if (ins.getOpcode() == Opcodes.NEW) {
                allocations.add(ins);
            } else if (ins.getOpcode() == Opcodes.ACONST_NULL) {
                aconstNull = ins;
            } else if (ins.getOpcode() == Opcodes.ALOAD && ins.getVarIndex() == 1) {
                aloadParam = ins;
            }
        }
        check(allocations.size() >= 2, "at least two allocation instructions");
        check(aconstNull != null, "aconst_null present");
        check(aloadParam != null, "parameter load present");

        AliasAnalysis.AbstractReference first =
                AliasAnalysis.referenceOf(method, allocations.get(0));
        AliasAnalysis.AbstractReference second =
                AliasAnalysis.referenceOf(method, allocations.get(1));
        check(first.getOrigin() == AliasAnalysis.Origin.ALLOCATION,
                "first reference is an allocation");
        check(AliasAnalysis.mayAlias(first, first) == AliasAnalysis.Result.MUST_ALIAS,
                "same site must alias");
        check(AliasAnalysis.mayAlias(first, second)
                == AliasAnalysis.Result.MUST_NOT_ALIAS,
                "distinct fresh sites never alias");

        AliasAnalysis.AbstractReference nullRef =
                AliasAnalysis.referenceOf(method, aconstNull);
        check(AliasAnalysis.mayAlias(nullRef, first)
                        == AliasAnalysis.Result.MUST_NOT_ALIAS,
                "null never aliases a fresh object");
        check(AliasAnalysis.mayAlias(nullRef, nullRef)
                == AliasAnalysis.Result.MUST_ALIAS, "null aliases null");

        AliasAnalysis.AbstractReference paramRef =
                AliasAnalysis.referenceOf(method, aloadParam);
        check(paramRef.getOrigin() == AliasAnalysis.Origin.PARAMETER,
                "parameter provenance");
        checkEquals("arg0", paramRef.getDetail(), "parameter detail");
        check(AliasAnalysis.mayAlias(paramRef, paramRef)
                == AliasAnalysis.Result.MAY_ALIAS, "same slot may hold the same value");
        check(AliasAnalysis.mayAlias(paramRef, first)
                == AliasAnalysis.Result.UNKNOWN,
                "parameter vs fresh allocation cannot be decided");
        check(AliasAnalysis.mayAlias(nullRef, paramRef)
                == AliasAnalysis.Result.MAY_ALIAS, "null parameter is possible");
    }

    // ------------------------------------------------------------------
    // Multi-IR link
    // ------------------------------------------------------------------

    private static void testMultiIrLink() throws Exception {
        IsrClassFile cf = effectsClass();
        MultiIrLink link = MultiIrLink.build(cf);
        check(link.isConsistent(), "cross-IR consistency: "
                + link.getConsistencyProblems());
        checkEquals(cf.getMethods().size() * 3, link.getRecords().size(),
                "three preservation records per method");
        checkEquals(0, link.getFailedRecordCount(), "no failed records");

        int typeEffectPreserved = 0;
        int typeIdentityPartial = 0;
        for (int i = 0; i < link.getRecords().size(); i++) {
            IrPreservation record = link.getRecords().get(i);
            if (record.getInputIr() == IrKind.TYPE
                    && record.getOutputIr() == IrKind.EFFECT
                    && record.getValidationResult() == IrPreservation.Status.PRESERVED) {
                typeEffectPreserved++;
            }
            if (record.getInputIr() == IrKind.TYPE
                    && record.getOutputIr() == IrKind.IDENTITY
                    && record.getValidationResult() == IrPreservation.Status.PARTIAL) {
                typeIdentityPartial++;
            }
            if (record.getLostInformation().isEmpty()
                    && record.getValidationResult() != IrPreservation.Status.PRESERVED) {
                check(false, "lossy record must list what was lost: " + record);
            }
        }
        check(typeEffectPreserved >= 1, "TYPE->EFFECT preserved record present");
        check(typeIdentityPartial >= 1, "TYPE->IDENTITY partial record present");

        String key = "run([Ljava/lang/Object;)V";
        check(link.getMethodKeys().contains(key), "method key listed");
        ControlFlowGraph cfg = link.getControlFlowGraph("run", "([Ljava/lang/Object;)V");
        check(cfg != null && cfg.getStatus() == ControlFlowGraph.Status.OK,
                "CFG exposed through the link");
        EffectIr effects = link.getEffectIr("run", "([Ljava/lang/Object;)V");
        IdentityIr identity = link.getIdentityIr("run", "([Ljava/lang/Object;)V");
        check(effects != null && identity != null, "IRs exposed through the link");
        if (effects != null && identity != null) {
            checkEquals(effects.getCount(EffectKind.ALLOCATION),
                    identity.getAllocationCount(),
                    "allocation count agrees between EFFECT and IDENTITY");
            check(link.getTypeIr().getClassName().equals(cf.getName()),
                    "TypeIr bound to the class");
            check(link.getTypeHierarchy().isSubtype(cf.getName(), "java/lang/Object")
                    == TypeHierarchy.Relation.SUBTYPE, "class hierarchy includes the class");
        }
    }

    private static void testJavacCompiledClass() throws Exception {
        InputStream in = IsrAnalysisSelfTest.class.getResourceAsStream(
                "IsrAnalysisSelfTest.class");
        check(in != null, "self class resource available");
        if (in == null) {
            return;
        }
        byte[] bytes = readAll(in);
        IsrClassFile cf = IsrClassParser.parse(bytes);
        checkEquals("com/kbox/isr/analysis/IsrAnalysisSelfTest", cf.getName(),
                "self class name");
        check(cf.getMethods().size() >= 12, "enough methods: " + cf.getMethods().size());

        MultiIrLink link = MultiIrLink.build(cf);
        check(link.isConsistent(), "javac class cross-IR consistency: "
                + link.getConsistencyProblems());
        checkEquals(cf.getMethods().size() * 3, link.getRecords().size(),
                "record count for every method");

        int allocationTotal = 0;
        int identityOperations = 0;
        int builtCfgs = 0;
        int analysedEffects = 0;
        for (int i = 0; i < cf.getMethods().size(); i++) {
            IsrMethod method = cf.getMethods().get(i);
            String key = MultiIrLink.key(method);
            ControlFlowGraph cfg = link.getControlFlowGraph(method.getName(),
                    method.getDescriptor());
            check(cfg != null, "CFG entry exists for " + key);
            if (cfg != null && cfg.getStatus() == ControlFlowGraph.Status.OK) {
                builtCfgs++;
                Dominators dominators = Dominators.compute(cfg);
                checkEquals(cfg.getBlockCount(), dominators.getReachableBlockCount(),
                        "all blocks reachable for " + key);
            }
            EffectIr effects = link.getEffectIr(method.getName(), method.getDescriptor());
            IdentityIr identity = link.getIdentityIr(method.getName(), method.getDescriptor());
            if (effects != null) {
                analysedEffects += effects.getSiteCount();
            }
            if (identity != null) {
                allocationTotal += identity.getAllocationCount();
                identityOperations += identity.getIdentityOperationCount();
            }
        }
        check(builtCfgs >= 10, "CFGs built for javac methods: " + builtCfgs);
        check(analysedEffects > 100, "effects analysed: " + analysedEffects);
        check(allocationTotal > 0, "allocations found in test class: " + allocationTotal);
        check(identityOperations > 0,
                "identity operations found in test class: " + identityOperations);
    }

    // ------------------------------------------------------------------
    // Test inputs
    // ------------------------------------------------------------------

    private static IsrClassFile effectsClass() throws Exception {
        ClassNode cn = newClass("isr/gen/Effects");
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC, "f",
                "Ljava/lang/Object;", null, null));
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "shared",
                "Ljava/lang/Object;", null, null));

        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC, "run",
                "([Ljava/lang/Object;)V", null, null);
        LabelNode afterCompare = new LabelNode();

        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        mn.instructions.add(new InsnNode(Opcodes.MONITORENTER));
        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        mn.instructions.add(new InsnNode(Opcodes.MONITOREXIT));

        mn.instructions.add(new org.objectweb.asm.tree.TypeInsnNode(
                Opcodes.NEW, "java/lang/Object"));
        mn.instructions.add(new InsnNode(Opcodes.DUP));
        mn.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                "java/lang/Object", "<init>", "()V", false));
        mn.instructions.add(new VarInsnNode(Opcodes.ASTORE, 2));

        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 2));
        mn.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                "java/lang/System", "identityHashCode",
                "(Ljava/lang/Object;)I", false));
        mn.instructions.add(new InsnNode(Opcodes.POP));

        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new InsnNode(Opcodes.AALOAD));
        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 2));
        mn.instructions.add(new JumpInsnNode(Opcodes.IF_ACMPNE, afterCompare));
        mn.instructions.add(afterCompare);

        mn.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC,
                "java/lang/System", "out", "Ljava/io/PrintStream;"));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL,
                "java/io/PrintStream", "println", "(I)V", false));

        mn.instructions.add(new org.objectweb.asm.tree.TypeInsnNode(
                Opcodes.NEW, "java/util/IdentityHashMap"));
        mn.instructions.add(new InsnNode(Opcodes.DUP));
        mn.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                "java/util/IdentityHashMap", "<init>", "()V", false));
        mn.instructions.add(new InsnNode(Opcodes.POP));

        mn.instructions.add(new org.objectweb.asm.tree.TypeInsnNode(
                Opcodes.NEW, "java/lang/ref/WeakReference"));
        mn.instructions.add(new InsnNode(Opcodes.DUP));
        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 2));
        mn.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                "java/lang/ref/WeakReference", "<init>",
                "(Ljava/lang/Object;)V", false));
        mn.instructions.add(new InsnNode(Opcodes.POP));

        mn.instructions.add(new InsnNode(Opcodes.ACONST_NULL));
        mn.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC,
                "isr/gen/Effects", "shared", "Ljava/lang/Object;"));
        mn.instructions.add(new InsnNode(Opcodes.ACONST_NULL));
        mn.instructions.add(new FieldInsnNode(Opcodes.PUTSTATIC,
                "isr/gen/Effects", "shared", "Ljava/lang/Object;"));
        mn.instructions.add(new InsnNode(Opcodes.RETURN));

        cn.methods.add(mn);
        return IsrClassParser.parse(
                write(cn, ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS));
    }

    private static IsrMethod parseMethod(ClassNode cn, String name, String descriptor)
            throws Exception {
        return parseMethod(cn, name, descriptor,
                ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
    }

    private static IsrMethod parseMethod(ClassNode cn, String name, String descriptor,
                                         int writeFlags) throws Exception {
        IsrClassFile cf = IsrClassParser.parse(write(cn, writeFlags));
        IsrMethod method = cf.findMethod(name, descriptor);
        if (method == null) {
            throw new IllegalStateException("method not found: " + name + descriptor);
        }
        return method;
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static int countEdges(ControlFlowGraph cfg, CfgEdge.Kind kind) {
        int n = 0;
        for (int i = 0; i < cfg.getEdges().size(); i++) {
            if (cfg.getEdges().get(i).getKind() == kind) {
                n++;
            }
        }
        return n;
    }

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
