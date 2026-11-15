package com.kbox.isr.sdg;

import com.kbox.isr.analysis.cfg.BasicBlock;
import com.kbox.isr.analysis.cfg.ControlFlowGraph;
import com.kbox.isr.analysis.cfg.PostDominators;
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
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * P3 self-test for the semantic dependency graph.
 *
 * <p>No JUnit: every assertion prints [PASS] / [FAIL] and the process exits
 * with code 1 when anything fails. Fixtures are ASM-generated classes covering
 * straight-line, branch, loop, field, array, try/catch and identity code plus
 * one real javac-compiled class (this test), so the evidence does not depend on
 * pre-built artifacts.</p>
 */
public final class IsrSdgSelfTest {

    private static int passCount;
    private static int failCount;

    public static void main(String[] args) {
        run("sdg-linear", new Body() {
            public void run() throws Exception {
                testLinear();
            }
        });
        run("sdg-branch-control", new Body() {
            public void run() throws Exception {
                testBranchControl();
            }
        });
        run("sdg-loop", new Body() {
            public void run() throws Exception {
                testLoop();
            }
        });
        run("sdg-fields", new Body() {
            public void run() throws Exception {
                testFields();
            }
        });
        run("sdg-arrays", new Body() {
            public void run() throws Exception {
                testArrays();
            }
        });
        run("sdg-try-catch", new Body() {
            public void run() throws Exception {
                testTryCatch();
            }
        });
        run("sdg-identity", new Body() {
            public void run() throws Exception {
                testIdentity();
            }
        });
        run("sdg-post-dominators", new Body() {
            public void run() throws Exception {
                testPostDominators();
            }
        });
        run("sdg-det-serialization", new Body() {
            public void run() throws Exception {
                testDeterministicSerialization();
            }
        });
        run("sdg-no-code", new Body() {
            public void run() throws Exception {
                testNoCode();
            }
        });
        run("sdg-javac-class", new Body() {
            public void run() throws Exception {
                testJavacCompiledClass();
            }
        });

        System.out.println();
        System.out.println("ISR-X P3 SelfTest: PASS=" + passCount + " FAIL=" + failCount);
        if (failCount > 0) {
            System.exit(1);
        }
    }

    // ------------------------------------------------------------------
    // Straight line
    // ------------------------------------------------------------------

    private static void testLinear() throws Exception {
        ClassNode cn = newClass("isr/gen/SdgLinear");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "linear", "(I)I", null, null);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 1));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "linear", "(I)I");
        SdgGraph graph = SdgBuilder.build(method);
        check(graph.getStatus() == SdgGraph.Status.OK, "linear graph is OK");
        checkEquals(4, graph.getCoverage().getInstructionCount(),
                "linear instruction count");
        checkEquals(4, graph.getNodesOfKind(SdgNode.Kind.INSTRUCTION).size(),
                "one node per instruction");
        checkEquals(1, graph.getNodesOfKind(SdgNode.Kind.PARAMETER).size(),
                "one parameter node");

        int load0 = bciOf(method, Opcodes.ILOAD, 0);
        int store = bciOf(method, Opcodes.ISTORE, 0);
        int load1 = bciOf(method, Opcodes.ILOAD, 1);

        SdgNode parameter = graph.getNodesOfKind(SdgNode.Kind.PARAMETER).get(0);
        check(graph.hasEdge(parameter.getId(), nodeId(graph, load0),
                SdgEdge.Kind.DATA_LOCAL), "parameter definition reaches first load");
        check(graph.hasEdge(nodeId(graph, store), nodeId(graph, load1),
                SdgEdge.Kind.DATA_LOCAL), "store definition reaches later load");
        check(graph.findEdge(nodeId(graph, store), nodeId(graph, load1),
                SdgEdge.Kind.DATA_LOCAL).getEvidence().contains("v1"),
                "local dependency names the variable slot");

        SdgValidator.Result result = SdgValidator.validate(graph);
        check(result.isConsistent(), "linear graph validates: " + result.format());
    }

    // ------------------------------------------------------------------
    // Branch / control dependency
    // ------------------------------------------------------------------

    private static void testBranchControl() throws Exception {
        ClassNode cn = newClass("isr/gen/SdgBranch");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "pick", "(I)I", null, null);
        LabelNode otherwise = new LabelNode();
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new JumpInsnNode(Opcodes.IFLE, otherwise));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(otherwise);
        mn.instructions.add(new InsnNode(Opcodes.ICONST_2));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "pick", "(I)I");
        SdgGraph graph = SdgBuilder.build(method);
        check(graph.getStatus() == SdgGraph.Status.OK, "branch graph is OK");

        int branchBci = bciOf(method, Opcodes.IFLE, 0);
        int thenBci = bciOf(method, Opcodes.ICONST_1, 0);
        int elseBci = bciOf(method, Opcodes.ICONST_2, 0);
        int branchNode = nodeId(graph, branchBci);

        check(graph.hasEdge(branchNode, nodeId(graph, thenBci),
                SdgEdge.Kind.CONTROL), "then block is control-dependent on branch");
        check(graph.hasEdge(branchNode, nodeId(graph, elseBci),
                SdgEdge.Kind.CONTROL), "else block is control-dependent on branch");
        checkEquals(2, graph.getOutgoingEdges(branchNode).size() > 0
                        ? graph.getEdgeCount(SdgEdge.Kind.CONTROL) : 0,
                "two control dependencies from the branch");

        SdgValidator.Result result = SdgValidator.validate(graph);
        check(result.isConsistent(), "branch graph validates: " + result.format());
    }

    // ------------------------------------------------------------------
    // Loop / reaching definitions across the back edge
    // ------------------------------------------------------------------

    private static void testLoop() throws Exception {
        ClassNode cn = newClass("isr/gen/SdgLoop");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "sum", "(I)I", null, null);
        LabelNode header = new LabelNode();
        LabelNode exit = new LabelNode();
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 1));
        mn.instructions.add(header);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new JumpInsnNode(Opcodes.IF_ICMPGE, exit));
        mn.instructions.add(new IincInsnNode(1, 1));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, header));
        mn.instructions.add(exit);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "sum", "(I)I");
        ControlFlowGraph cfg = ControlFlowGraph.build(method);
        check(cfg.hasLoop(), "loop fixture has a back edge");

        SdgGraph graph = SdgBuilder.build(method);
        check(graph.getStatus() == SdgGraph.Status.OK, "loop graph is OK");

        int headerLoad = bciOfVar(method, Opcodes.ILOAD, 1, 0);
        int exitLoad = bciOfVar(method, Opcodes.ILOAD, 1, 1);
        int store = bciOf(method, Opcodes.ISTORE, 0);
        int increment = bciOf(method, Opcodes.IINC, 0);

        int incoming = graph.getIncomingEdges(nodeId(graph, headerLoad)).size();
        check(incoming >= 2, "loop header load sees multiple reaching definitions ("
                + incoming + ")");
        check(graph.hasEdge(nodeId(graph, store), nodeId(graph, headerLoad),
                SdgEdge.Kind.DATA_LOCAL), "loop entry definition reaches header");
        check(graph.hasEdge(nodeId(graph, increment), nodeId(graph, headerLoad),
                SdgEdge.Kind.DATA_LOCAL), "increment reaches header through back edge");
        check(graph.hasEdge(nodeId(graph, increment), nodeId(graph, exitLoad),
                SdgEdge.Kind.DATA_LOCAL), "exit load sees the last increment");

        SdgValidator.Result result = SdgValidator.validate(graph);
        check(result.isConsistent(), "loop graph validates: " + result.format());
    }

    // ------------------------------------------------------------------
    // Fields
    // ------------------------------------------------------------------

    private static void testFields() throws Exception {
        ClassNode cn = newClass("isr/gen/SdgFields");
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC, "value", "I", null, null));
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC, "bump", "()V", null, null);
        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        mn.instructions.add(new FieldInsnNode(Opcodes.GETFIELD,
                "isr/gen/SdgFields", "value", "I"));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_1));
        mn.instructions.add(new InsnNode(Opcodes.IADD));
        mn.instructions.add(new FieldInsnNode(Opcodes.PUTFIELD,
                "isr/gen/SdgFields", "value", "I"));
        mn.instructions.add(new InsnNode(Opcodes.RETURN));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "bump", "()V");
        SdgGraph graph = SdgBuilder.build(method);
        check(graph.getStatus() == SdgGraph.Status.OK, "field graph is OK");
        checkEquals(1, graph.getNodesOfKind(SdgNode.Kind.FIELD).size(),
                "one symbolic instance-field node");

        SdgNode field = graph.getNodesOfKind(SdgNode.Kind.FIELD).get(0);
        int read = bciOf(method, Opcodes.GETFIELD, 0);
        int write = bciOf(method, Opcodes.PUTFIELD, 0);
        check(graph.hasEdge(field.getId(), nodeId(graph, read),
                SdgEdge.Kind.DATA_FIELD_READ), "field node flows into the read");
        check(graph.hasEdge(nodeId(graph, write), field.getId(),
                SdgEdge.Kind.DATA_FIELD_WRITE), "write flows into the field node");
        check(graph.hasEdge(nodeId(graph, read), nodeId(graph, write),
                SdgEdge.Kind.EFFECT_ORDER), "same-target read/write are ordered");

        SdgValidator.Result result = SdgValidator.validate(graph);
        check(result.isConsistent(), "field graph validates: " + result.format());
    }

    // ------------------------------------------------------------------
    // Arrays (conservative aliasing)
    // ------------------------------------------------------------------

    private static void testArrays() throws Exception {
        ClassNode cn = newClass("isr/gen/SdgArrays");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "copy", "([II)V", null, null);
        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IASTORE));
        mn.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new InsnNode(Opcodes.IALOAD));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 2));
        mn.instructions.add(new InsnNode(Opcodes.RETURN));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "copy", "([II)V");
        SdgGraph graph = SdgBuilder.build(method);
        check(graph.getStatus() == SdgGraph.Status.OK, "array graph is OK");
        checkEquals(1, graph.getNodesOfKind(SdgNode.Kind.ARRAY).size(),
                "one conservative array node");

        SdgNode array = graph.getNodesOfKind(SdgNode.Kind.ARRAY).get(0);
        int write = bciOf(method, Opcodes.IASTORE, 0);
        int read = bciOf(method, Opcodes.IALOAD, 0);
        check(graph.hasEdge(nodeId(graph, write), array.getId(),
                SdgEdge.Kind.DATA_ARRAY_WRITE), "array write flows into array node");
        check(graph.hasEdge(array.getId(), nodeId(graph, read),
                SdgEdge.Kind.DATA_ARRAY_READ), "array node flows into array read");
        check(graph.hasEdge(nodeId(graph, write), nodeId(graph, read),
                SdgEdge.Kind.EFFECT_ORDER), "array accesses are conservatively ordered");

        SdgValidator.Result result = SdgValidator.validate(graph);
        check(result.isConsistent(), "array graph validates: " + result.format());
    }

    // ------------------------------------------------------------------
    // Exception dependency
    // ------------------------------------------------------------------

    private static void testTryCatch() throws Exception {
        ClassNode cn = newClass("isr/gen/SdgTry");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "divide", "(II)I", null, null);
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
        mn.instructions.add(new VarInsnNode(Opcodes.ASTORE, 2));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_M1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler,
                "java/lang/ArithmeticException"));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "divide", "(II)I");
        SdgGraph graph = SdgBuilder.build(method);
        check(graph.getStatus() == SdgGraph.Status.OK, "try/catch graph is OK");

        int divide = bciOf(method, Opcodes.IDIV, 0);
        int handlerBci = bciOf(method, Opcodes.ASTORE, 0);
        SdgEdge edge = graph.findEdge(nodeId(graph, divide),
                nodeId(graph, handlerBci), SdgEdge.Kind.EXCEPTION);
        check(edge != null, "throwing instruction depends on the handler");
        check(edge != null && edge.getEvidence().contains(
                "java/lang/ArithmeticException"),
                "exception edge names the caught type");
        checkEquals(1, graph.getCoverage().getProtectedThrowingSites(),
                "one protected throwing site");

        SdgValidator.Result result = SdgValidator.validate(graph);
        check(result.isConsistent(), "try/catch graph validates: " + result.format());
    }

    // ------------------------------------------------------------------
    // Identity dependency
    // ------------------------------------------------------------------

    private static void testIdentity() throws Exception {
        ClassNode cn = newClass("isr/gen/SdgIdentity");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "hash", "()I", null, null);
        mn.instructions.add(new TypeInsnNode(Opcodes.NEW, "java/lang/Object"));
        mn.instructions.add(new InsnNode(Opcodes.DUP));
        mn.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                "java/lang/Object", "<init>", "()V", false));
        mn.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                "java/lang/System", "identityHashCode",
                "(Ljava/lang/Object;)I", false));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "hash", "()I");
        SdgGraph graph = SdgBuilder.build(method);
        check(graph.getStatus() == SdgGraph.Status.OK, "identity graph is OK");

        int allocation = bciOf(method, Opcodes.NEW, 0);
        int operation = -1;
        for (int i = 0; i < method.getInstructions().size(); i++) {
            IsrInstruction ins = method.getInstructions().get(i);
            if ("identityHashCode".equals(ins.getName())) {
                operation = ins.getBci();
                break;
            }
        }
        check(operation >= 0, "identityHashCode instruction found");
        check(graph.hasEdge(nodeId(graph, allocation), nodeId(graph, operation),
                SdgEdge.Kind.IDENTITY), "allocation feeds the identity operation");
        checkEquals(1, graph.getCoverage().getAllocationsMapped(),
                "allocation is mapped");

        SdgValidator.Result result = SdgValidator.validate(graph);
        check(result.isConsistent(), "identity graph validates: " + result.format());
    }

    // ------------------------------------------------------------------
    // Post-dominators
    // ------------------------------------------------------------------

    private static void testPostDominators() throws Exception {
        ClassNode cn = newClass("isr/gen/SdgDiamond");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "diamond", "(I)I", null, null);
        LabelNode otherwise = new LabelNode();
        LabelNode joinLabel = new LabelNode();
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new JumpInsnNode(Opcodes.IFEQ, otherwise));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_1));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, joinLabel));
        mn.instructions.add(otherwise);
        mn.instructions.add(new InsnNode(Opcodes.ICONST_2));
        mn.instructions.add(joinLabel);
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "diamond", "(I)I");
        ControlFlowGraph cfg = ControlFlowGraph.build(method);
        check(cfg.getStatus() == ControlFlowGraph.Status.OK, "diamond CFG is OK");

        PostDominators postDominators = PostDominators.compute(cfg);
        BasicBlock branch = cfg.getBlockAtBci(bciOf(method, Opcodes.IFEQ, 0));
        BasicBlock join = cfg.getBlockAtBci(bciOf(method, Opcodes.IRETURN, 0));
        check(branch != null && join != null, "diamond blocks located");
        check(postDominators.getImmediatePostDominator(branch.getId())
                == join.getId(), "join immediately post-dominates the branch");
        check(postDominators.postDominates(join.getId(), branch.getId()),
                "join post-dominates the branch");

        List<BasicBlock> successors = new ArrayList<BasicBlock>();
        for (int e = 0; e < branch.getOutgoingEdges().size(); e++) {
            int target = branch.getOutgoingEdges().get(e).getTargetBlockId();
            BasicBlock block = cfg.getBlocks().get(target);
            if (!successors.contains(block)) {
                successors.add(block);
            }
        }
        checkEquals(2, successors.size(), "branch has two successors");
        for (int i = 0; i < successors.size(); i++) {
            check(postDominators.getImmediatePostDominator(
                    successors.get(i).getId()) == join.getId(),
                    "arm " + i + " is immediately post-dominated by the join");
            check(!postDominators.postDominates(successors.get(i).getId(),
                    branch.getId()), "arm " + i + " does not post-dominate the branch");
        }
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    private static void testDeterministicSerialization() throws Exception {
        ClassNode cn = newClass("isr/gen/SdgLoop");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "sum", "(I)I", null, null);
        LabelNode header = new LabelNode();
        LabelNode exit = new LabelNode();
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 1));
        mn.instructions.add(header);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new JumpInsnNode(Opcodes.IF_ICMPGE, exit));
        mn.instructions.add(new IincInsnNode(1, 1));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, header));
        mn.instructions.add(exit);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "sum", "(I)I");
        String first = SdgSerializer.toText(SdgBuilder.build(method));
        String second = SdgSerializer.toText(SdgBuilder.build(method));
        check(first.equals(second), "two builds serialize identically");
        check(first.startsWith("SDG sum(I)I OK"), "serialization starts with SDG header");
        check(first.contains("\nN 0 METHOD_ENTRY"), "method entry is node 0");
        check(first.contains("DATA_LOCAL"), "serialization includes data edges");

        String summary = SdgSerializer.toSummary(SdgBuilder.build(method));
        check(summary.contains("DATA_LOCAL="), "summary counts data edges");
        check(summary.contains("CONTROL="), "summary counts control edges");
    }

    // ------------------------------------------------------------------
    // No code
    // ------------------------------------------------------------------

    private static void testNoCode() throws Exception {
        ClassNode cn = newClass("isr/gen/SdgAbstract");
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER | Opcodes.ACC_ABSTRACT;
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT,
                "abstractMethod", "()V", null, null);
        cn.methods.add(mn);

        IsrMethod method = parseMethod(cn, "abstractMethod", "()V");
        SdgGraph graph = SdgBuilder.build(method);
        check(graph.getStatus() == SdgGraph.Status.NO_CODE,
                "abstract method yields NO_CODE");
        checkEquals(0, graph.getNodeCount(), "NO_CODE graph has no nodes");
        checkEquals(0, graph.getEdgeCount(), "NO_CODE graph has no edges");
        SdgValidator.Result result = SdgValidator.validate(graph);
        check(result.isConsistent(), "NO_CODE graph validates: " + result.format());
    }

    // ------------------------------------------------------------------
    // Real javac-compiled class
    // ------------------------------------------------------------------

    private static void testJavacCompiledClass() throws Exception {
        InputStream in = IsrSdgSelfTest.class.getResourceAsStream(
                "/com/kbox/isr/sdg/IsrSdgSelfTest.class");
        check(in != null, "own class file is available");
        if (in == null) {
            return;
        }
        IsrClassFile classFile = IsrClassParser.parse(readAll(in));
        IsrMethod method = classFile.findMethod("check", "(ZLjava/lang/String;)V");
        check(method != null, "javac method check(boolean,String) found");
        if (method == null) {
            return;
        }
        SdgGraph graph = SdgBuilder.build(method);
        check(graph.getStatus() == SdgGraph.Status.OK,
                "javac method yields an OK graph");
        check(graph.getNodeCount() > 0, "javac graph has nodes");
        check(graph.getEdgeCount() > 0, "javac graph has edges");
        SdgValidator.Result result = SdgValidator.validate(graph);
        check(result.isConsistent(),
                "javac graph validates: " + result.format());
    }

    // ------------------------------------------------------------------
    // Fixture helpers
    // ------------------------------------------------------------------

    private static IsrMethod parseMethod(ClassNode cn, String name,
                                         String descriptor) throws Exception {
        ClassWriter cw = new ClassWriter(
                ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        IsrClassFile classFile = IsrClassParser.parse(cw.toByteArray());
        IsrMethod method = classFile.findMethod(name, descriptor);
        if (method == null) {
            throw new IllegalStateException("method not found: " + name + descriptor);
        }
        return method;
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

    private static int bciOf(IsrMethod method, int opcode, int occurrence) {
        int seen = 0;
        for (int i = 0; i < method.getInstructions().size(); i++) {
            IsrInstruction ins = method.getInstructions().get(i);
            if (ins.getOpcode() == opcode) {
                if (seen == occurrence) {
                    return ins.getBci();
                }
                seen++;
            }
        }
        throw new IllegalStateException("opcode " + opcode + " occurrence "
                + occurrence + " not found in " + method);
    }

    private static int bciOfVar(IsrMethod method, int opcode, int varIndex,
                                int occurrence) {
        int seen = 0;
        for (int i = 0; i < method.getInstructions().size(); i++) {
            IsrInstruction ins = method.getInstructions().get(i);
            if (ins.getOpcode() == opcode && ins.getVarIndex() == varIndex) {
                if (seen == occurrence) {
                    return ins.getBci();
                }
                seen++;
            }
        }
        throw new IllegalStateException("opcode " + opcode + " var " + varIndex
                + " occurrence " + occurrence + " not found in " + method);
    }

    private static int nodeId(SdgGraph graph, int bci) {
        SdgNode node = graph.findInstructionNode(bci);
        if (node == null) {
            throw new IllegalStateException("no SDG node at bci " + bci);
        }
        return node.getId();
    }

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) > 0) {
            out.write(buffer, 0, read);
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
        check(expected == actual, what + " (expected=" + expected
                + ", actual=" + actual + ")");
    }

    private static void checkEquals(Object expected, Object actual, String what) {
        boolean ok = expected == null ? actual == null : expected.equals(actual);
        check(ok, what + " (expected=" + expected + ", actual=" + actual + ")");
    }
}
