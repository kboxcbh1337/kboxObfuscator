package com.kbox.isr.graph;

import com.kbox.isr.frontend.IsrClassFile;
import com.kbox.isr.frontend.IsrClassParser;
import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;
import com.kbox.isr.sdg.SdgBuilder;
import com.kbox.isr.sdg.SdgGraph;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.List;

/**
 * P5 self-test for the executable graph core.
 *
 * <p>No JUnit: every assertion prints [PASS] / [FAIL] and the process exits
 * with code 1 when anything fails. Fixtures are ASM-generated classes that are
 * also loaded and invoked on the real JVM, so every evaluator result is checked
 * against the genuine JVM behaviour (differential truth) instead of hand-written
 * expectations alone.</p>
 */
public final class IsrGraphSelfTest {

    private static int passCount;
    private static int failCount;

    public static void main(String[] args) {
        run("graph-loader-linear", new Body() {
            public void run() throws Exception {
                testGraphLoaderLinear();
            }
        });
        run("eval-linear-int", new Body() {
            public void run() throws Exception {
                testLinearInt();
            }
        });
        run("eval-branch", new Body() {
            public void run() throws Exception {
                testBranch();
            }
        });
        run("eval-loop", new Body() {
            public void run() throws Exception {
                testLoop();
            }
        });
        run("eval-switch", new Body() {
            public void run() throws Exception {
                testSwitch();
            }
        });
        run("eval-try-catch", new Body() {
            public void run() throws Exception {
                testTryCatch();
            }
        });
        run("eval-long-double", new Body() {
            public void run() throws Exception {
                testLongDouble();
            }
        });
        run("eval-stack-ops", new Body() {
            public void run() throws Exception {
                testStackOps();
            }
        });
        run("eval-instance-method", new Body() {
            public void run() throws Exception {
                testInstanceMethod();
            }
        });
        run("eval-budget", new Body() {
            public void run() throws Exception {
                testBudget();
            }
        });
        run("eval-unsupported", new Body() {
            public void run() throws Exception {
                testUnsupported();
            }
        });
        run("eval-no-code", new Body() {
            public void run() throws Exception {
                testNoCode();
            }
        });
        run("eval-athrow-null", new Body() {
            public void run() throws Exception {
                testAthrowNull();
            }
        });
        run("exception-dispatch", new Body() {
            public void run() throws Exception {
                testExceptionDispatch();
            }
        });
        run("eval-determinism", new Body() {
            public void run() throws Exception {
                testDeterminism();
            }
        });
        run("scheduler", new Body() {
            public void run() throws Exception {
                testScheduler();
            }
        });
        run("sdg-evidence", new Body() {
            public void run() throws Exception {
                testSdgEvidence();
            }
        });

        System.out.println();
        System.out.println("ISR-X P5 SelfTest: PASS=" + passCount + " FAIL=" + failCount);
        if (failCount > 0) {
            System.exit(1);
        }
    }

    // ------------------------------------------------------------------
    // Graph loading
    // ------------------------------------------------------------------

    private static void testGraphLoaderLinear() throws Exception {
        ClassNode cn = linearClass();
        IsrMethod method = parse(cn, "mix", "(II)I");
        GraphLoader.Graph graph = GraphLoader.load(method);

        check(graph.getStatus() == GraphLoader.Status.OK,
                "linear graph loads: " + graph.getProblems());
        check(graph.isUsable(), "linear graph is usable");
        check(graph.getProblems().isEmpty(), "linear graph has no problems");
        GraphLoader.Block entry = graph.getEntryBlock();
        check(entry != null && entry.getStartBci() == 0,
                "entry block starts at BCI 0");
        checkEquals(1, graph.getBlockCount(), "linear method has one block");
        checkEquals(0, graph.getEdgeCount(), "linear method has no edge");

        int covered = 0;
        for (GraphLoader.Block block : graph.getBlocks()) {
            covered += block.getInstructionCount();
            GraphLoader.Block atStart = graph.getBlockAtBci(block.getStartBci());
            check(atStart != null && atStart.getId() == block.getId(),
                    "block B" + block.getId() + " is addressable by its start BCI");
            for (GraphLoader.Edge edge : block.getOutgoingEdges()) {
                check(graph.getBlock(edge.getTargetBlockId()) != null,
                        "edge " + edge + " targets a known block");
            }
        }
        checkEquals(method.getInstructions().size(), covered,
                "block coverage equals instruction count");
        checkEquals(8, graph.getInstructionCount(), "instruction count is 8");
        checkEquals(-1, graph.getSdgNodeCount(), "no SDG evidence without an SDG");
    }

    // ------------------------------------------------------------------
    // Straight-line arithmetic
    // ------------------------------------------------------------------

    private static void testLinearInt() throws Exception {
        ClassNode cn = linearClass();
        IsrMethod method = parse(cn, "mix", "(II)I");
        Class<?> javaType = define(cn);

        GraphEvaluator.Result result = GraphEvaluator.evaluate(method,
                ExecutionState.Value.ofInt(5), ExecutionState.Value.ofInt(9));
        check(result.isReturned(), "mix(5,9) returns: " + result.describe());
        checkEquals(17, result.getReturnValue().getIntValue(), "mix(5,9)");

        int[][] cases = new int[][]{{5, 9}, {-2, 100}, {0, 0}, {1234, -567}};
        for (int i = 0; i < cases.length; i++) {
            int a = cases[i][0];
            int b = cases[i][1];
            int truth = callInt(javaType, "mix", new Class<?>[]{int.class, int.class},
                    new Object[]{Integer.valueOf(a), Integer.valueOf(b)});
            GraphEvaluator.Result actual = GraphEvaluator.evaluate(method,
                    ExecutionState.Value.ofInt(a), ExecutionState.Value.ofInt(b));
            check(actual.isReturned() && actual.getReturnValue().getIntValue() == truth,
                    "mix(" + a + "," + b + ") matches the JVM: " + actual.describe());
        }
        check(result.getSteps() > 0, "steps are counted");
        check(!result.getTrace().isEmpty(), "trace records executed instructions");
        checkEquals(0, result.getBlockOrder().get(0).intValue(),
                "block order starts at the entry block");
    }

    // ------------------------------------------------------------------
    // Branch
    // ------------------------------------------------------------------

    private static void testBranch() throws Exception {
        ClassNode cn = newClass("isr/gen/EvalBranch");
        MethodNode mn = staticMethod("max", "(II)I");
        LabelNode otherwise = new LabelNode();
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new JumpInsnNode(Opcodes.IF_ICMPLE, otherwise));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(otherwise);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);

        IsrMethod method = parse(cn, "max", "(II)I");
        GraphLoader.Graph graph = GraphLoader.load(method);
        check(graph.isUsable(), "branch graph is usable");
        check(graph.getEdges().size() == 2,
                "branch graph has taken/not-taken edges ("
                        + graph.getEdges().size() + ")");

        Class<?> javaType = define(cn);
        int[][] cases = new int[][]{{3, 9}, {9, 3}, {-4, -4}, {Integer.MIN_VALUE, 0}};
        for (int i = 0; i < cases.length; i++) {
            int a = cases[i][0];
            int b = cases[i][1];
            int truth = callInt(javaType, "max", new Class<?>[]{int.class, int.class},
                    new Object[]{Integer.valueOf(a), Integer.valueOf(b)});
            GraphEvaluator.Result actual = GraphEvaluator.evaluate(method,
                    ExecutionState.Value.ofInt(a), ExecutionState.Value.ofInt(b));
            check(actual.isReturned() && actual.getReturnValue().getIntValue() == truth,
                    "max(" + a + "," + b + ") matches the JVM: " + actual.describe());
        }
    }

    // ------------------------------------------------------------------
    // Loop
    // ------------------------------------------------------------------

    private static void testLoop() throws Exception {
        ClassNode cn = loopClass();
        IsrMethod method = parse(cn, "sumTo", "(I)I");
        GraphLoader.Graph graph = GraphLoader.load(method);
        check(graph.isUsable(), "loop graph is usable");
        check(graph.getCfg() != null && graph.getCfg().hasLoop(),
                "loop graph exposes a back edge");

        Class<?> javaType = define(cn);
        int[] inputs = new int[]{0, 1, 5, 40};
        for (int i = 0; i < inputs.length; i++) {
            int n = inputs[i];
            int truth = callInt(javaType, "sumTo", new Class<?>[]{int.class},
                    new Object[]{Integer.valueOf(n)});
            GraphEvaluator.Result actual = GraphEvaluator.evaluate(method,
                    ExecutionState.Value.ofInt(n));
            check(actual.isReturned() && actual.getReturnValue().getIntValue() == truth,
                    "sumTo(" + n + ") matches the JVM: " + actual.describe());
        }
        GraphEvaluator.Result five = GraphEvaluator.evaluate(method,
                ExecutionState.Value.ofInt(5));
        check(five.getBlockOrder().size() > 3,
                "loop revisits blocks (" + five.getBlockOrder().size() + " dispatches)");
    }

    // ------------------------------------------------------------------
    // Switch
    // ------------------------------------------------------------------

    private static void testSwitch() throws Exception {
        ClassNode cn = newClass("isr/gen/EvalSwitch");
        cn.methods.add(tableSwitchMethod());
        cn.methods.add(lookupSwitchMethod());
        Class<?> javaType = define(cn);

        IsrMethod table = parse(cn, "classify", "(I)I");
        int[] tableInputs = new int[]{0, 1, 2, 3, -1};
        for (int i = 0; i < tableInputs.length; i++) {
            int x = tableInputs[i];
            int truth = callInt(javaType, "classify", new Class<?>[]{int.class},
                    new Object[]{Integer.valueOf(x)});
            GraphEvaluator.Result actual = GraphEvaluator.evaluate(table,
                    ExecutionState.Value.ofInt(x));
            check(actual.isReturned() && actual.getReturnValue().getIntValue() == truth,
                    "tableswitch classify(" + x + ") matches the JVM: "
                            + actual.describe());
        }

        IsrMethod lookup = parse(cn, "lookup", "(I)I");
        int[] lookupInputs = new int[]{-5, 100, 0, 7};
        for (int i = 0; i < lookupInputs.length; i++) {
            int x = lookupInputs[i];
            int truth = callInt(javaType, "lookup", new Class<?>[]{int.class},
                    new Object[]{Integer.valueOf(x)});
            GraphEvaluator.Result actual = GraphEvaluator.evaluate(lookup,
                    ExecutionState.Value.ofInt(x));
            check(actual.isReturned() && actual.getReturnValue().getIntValue() == truth,
                    "lookupswitch lookup(" + x + ") matches the JVM: "
                            + actual.describe());
        }
    }

    // ------------------------------------------------------------------
    // Try / catch
    // ------------------------------------------------------------------

    private static void testTryCatch() throws Exception {
        ClassNode cn = newClass("isr/gen/EvalTry");
        cn.methods.add(guardedDivMethod("safeDiv", "java/lang/ArithmeticException", -1));
        cn.methods.add(guardedDivMethod("anyDiv", null, -3));
        cn.methods.add(guardedDivMethod("catchRuntime", "java/lang/RuntimeException", -2));
        cn.methods.add(rawDivMethod());
        Class<?> javaType = define(cn);

        IsrMethod safe = parse(cn, "safeDiv", "(II)I");
        GraphEvaluator.Result caught = GraphEvaluator.evaluate(safe,
                ExecutionState.Value.ofInt(1), ExecutionState.Value.ofInt(0));
        check(caught.isReturned(), "safeDiv(1,0) is caught: " + caught.describe());
        checkEquals(-1, caught.getReturnValue().getIntValue(), "caught result is -1");
        checkEquals(callInt(javaType, "safeDiv", new Class<?>[]{int.class, int.class},
                        new Object[]{Integer.valueOf(10), Integer.valueOf(2)}),
                GraphEvaluator.evaluate(safe, ExecutionState.Value.ofInt(10),
                        ExecutionState.Value.ofInt(2)).getReturnValue().getIntValue(),
                "safeDiv(10,2) matches the JVM");

        GraphEvaluator.Result any = GraphEvaluator.evaluate(
                parse(cn, "anyDiv", "(II)I"),
                ExecutionState.Value.ofInt(7), ExecutionState.Value.ofInt(0));
        check(any.isReturned() && any.getReturnValue().getIntValue() == -3,
                "any-handler catches ArithmeticException: " + any.describe());

        GraphEvaluator.Result escaped = GraphEvaluator.evaluate(
                parse(cn, "rawDiv", "(II)I"),
                ExecutionState.Value.ofInt(1), ExecutionState.Value.ofInt(0));
        check(escaped.isThrew(), "rawDiv(1,0) escapes: " + escaped.describe());
        checkEquals("java/lang/ArithmeticException", escaped.getExceptionType(),
                "escaped type is ArithmeticException");

        String jvmType = null;
        try {
            callInt(javaType, "rawDiv", new Class<?>[]{int.class, int.class},
                    new Object[]{Integer.valueOf(1), Integer.valueOf(0)});
        } catch (java.lang.reflect.InvocationTargetException e) {
            jvmType = e.getCause().getClass().getName();
        }
        checkEquals("java.lang.ArithmeticException", jvmType,
                "the JVM throws the same type");

        GraphLoader.Graph safeGraph = GraphLoader.load(safe);
        int divBci = bciOf(safe, Opcodes.IDIV, 0);
        int handlerBci = bciOf(safe, Opcodes.ASTORE, 0);
        boolean handlerEdge = false;
        for (GraphLoader.Edge edge : safeGraph.getEdges()) {
            if (edge.isExceptionEdge()
                    && edge.getTargetBlockId() == safeGraph
                    .getBlockAtBci(handlerBci).getId()
                    && edge.getTryStartBci() >= 0) {
                handlerEdge = true;
            }
        }
        check(handlerEdge, "graph carries an exception edge to the handler at "
                + handlerBci + " (throw at " + divBci + ")");
    }

    private static void testExceptionDispatch() throws Exception {
        ClassNode cn = newClass("isr/gen/EvalDispatch");
        cn.methods.add(guardedDivMethod("safeDiv", "java/lang/ArithmeticException", -1));
        cn.methods.add(guardedDivMethod("catchRuntime", "java/lang/RuntimeException", -2));
        cn.methods.add(guardedDivMethod("anyDiv", null, -3));
        cn.methods.add(rawDivMethod());

        IsrMethod safe = parse(cn, "safeDiv", "(II)I");
        int divBci = bciOf(safe, Opcodes.IDIV, 0);
        int handlerBci = bciOf(safe, Opcodes.ASTORE, 0);

        ExceptionDispatcher.Result exact = ExceptionDispatcher.dispatch(safe, divBci,
                "java/lang/ArithmeticException");
        check(exact.isHandled(), "exact type dispatch is handled: " + exact);
        checkEquals(handlerBci, exact.getHandlerBci(), "handler BCI is the ASTORE");

        ExceptionDispatcher.Result mismatch = ExceptionDispatcher.dispatch(safe, divBci,
                "java/lang/NullPointerException");
        check(mismatch.getOutcome() == ExceptionDispatcher.Outcome.ESCAPED,
                "unrelated type escapes: " + mismatch);

        ExceptionDispatcher.Result outside = ExceptionDispatcher.dispatch(safe,
                bciOf(safe, Opcodes.ASTORE, 0), "java/lang/ArithmeticException");
        check(outside.getOutcome() == ExceptionDispatcher.Outcome.ESCAPED,
                "handler code is outside the protected range: " + outside);

        ExceptionDispatcher.Result unknown = ExceptionDispatcher.dispatch(safe, divBci, null);
        check(unknown.getOutcome() == ExceptionDispatcher.Outcome.ESCAPED,
                "unknown thrown type only matches an any handler: " + unknown);

        IsrMethod any = parse(cn, "anyDiv", "(II)I");
        ExceptionDispatcher.Result anyResult = ExceptionDispatcher.dispatch(any,
                bciOf(any, Opcodes.IDIV, 0), "java/lang/IllegalStateException");
        check(anyResult.isHandled() && anyResult.getMatchedType() == null,
                "any handler matches every type: " + anyResult);

        IsrMethod runtime = parse(cn, "catchRuntime", "(II)I");
        int runtimeDiv = bciOf(runtime, Opcodes.IDIV, 0);
        ExceptionDispatcher.Result noOracle = ExceptionDispatcher.dispatch(runtime,
                runtimeDiv, "java/lang/ArithmeticException");
        check(noOracle.getOutcome() == ExceptionDispatcher.Outcome.ESCAPED,
                "without a hierarchy oracle a subtype does not match: " + noOracle);
        ExceptionDispatcher.Result oracle = ExceptionDispatcher.dispatch(runtime,
                runtimeDiv, "java/lang/ArithmeticException",
                new ExceptionDispatcher.TypeResolver() {
                    public boolean isSubtype(String thrownType, String handlerType) {
                        return "java/lang/ArithmeticException".equals(thrownType)
                                && "java/lang/RuntimeException".equals(handlerType);
                    }
                });
        check(oracle.isHandled(), "a hierarchy oracle enables the subtype match: " + oracle);

        ExceptionDispatcher.Result none = ExceptionDispatcher.dispatch(
                parse(cn, "rawDiv", "(II)I"), 0, "java/lang/ArithmeticException");
        check(none.getOutcome() == ExceptionDispatcher.Outcome.NO_HANDLER_TABLE,
                "method without a table reports NO_HANDLER_TABLE: " + none);
    }

    // ------------------------------------------------------------------
    // long / double
    // ------------------------------------------------------------------

    private static void testLongDouble() throws Exception {
        ClassNode cn = newClass("isr/gen/EvalWide");
        MethodNode scaled = staticMethod("scaled", "(JD)J");
        scaled.instructions.add(new VarInsnNode(Opcodes.LLOAD, 0));
        scaled.instructions.add(new VarInsnNode(Opcodes.DLOAD, 2));
        scaled.instructions.add(new LdcInsnNode(Double.valueOf(2.0d)));
        scaled.instructions.add(new InsnNode(Opcodes.DMUL));
        scaled.instructions.add(new InsnNode(Opcodes.D2L));
        scaled.instructions.add(new InsnNode(Opcodes.LADD));
        scaled.instructions.add(new InsnNode(Opcodes.LRETURN));
        cn.methods.add(scaled);

        MethodNode add = staticMethod("add", "(FF)F");
        add.instructions.add(new VarInsnNode(Opcodes.FLOAD, 0));
        add.instructions.add(new VarInsnNode(Opcodes.FLOAD, 1));
        add.instructions.add(new InsnNode(Opcodes.FADD));
        add.instructions.add(new InsnNode(Opcodes.FRETURN));
        cn.methods.add(add);

        MethodNode compare = staticMethod("compare", "(JJ)I");
        compare.instructions.add(new VarInsnNode(Opcodes.LLOAD, 0));
        compare.instructions.add(new VarInsnNode(Opcodes.LLOAD, 2));
        compare.instructions.add(new InsnNode(Opcodes.LCMP));
        compare.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(compare);

        Class<?> javaType = define(cn);
        IsrMethod scaledMethod = parse(cn, "scaled", "(JD)J");
        long[][] wideCases = new long[][]{{5L, 0L}, {7L, 0L}, {-3L, 0L}};
        double[] doubles = new double[]{2.5d, -1.25d, 0.75d};
        for (int i = 0; i < wideCases.length; i++) {
            long a = wideCases[i][0];
            double b = doubles[i];
            long truth = ((Long) javaType.getMethod("scaled",
                    new Class<?>[]{long.class, double.class})
                    .invoke(null, new Object[]{Long.valueOf(a), Double.valueOf(b)}))
                    .longValue();
            GraphEvaluator.Result actual = GraphEvaluator.evaluate(scaledMethod,
                    ExecutionState.Value.ofLong(a), ExecutionState.Value.ofDouble(b));
            check(actual.isReturned() && actual.getReturnValue().getLongValue() == truth,
                    "scaled(" + a + "," + b + ") matches the JVM: " + actual.describe());
        }

        IsrMethod addMethod = parse(cn, "add", "(FF)F");
        float truthFloat = ((Float) javaType.getMethod("add",
                new Class<?>[]{float.class, float.class})
                .invoke(null, new Object[]{Float.valueOf(1.5f), Float.valueOf(2.25f)}))
                .floatValue();
        GraphEvaluator.Result actualFloat = GraphEvaluator.evaluate(addMethod,
                ExecutionState.Value.ofFloat(1.5f), ExecutionState.Value.ofFloat(2.25f));
        check(actualFloat.isReturned()
                        && Math.abs(actualFloat.getReturnValue().getFloatValue() - truthFloat) < 1e-6,
                "float add matches the JVM: " + actualFloat.describe());

        IsrMethod compareMethod = parse(cn, "compare", "(JJ)I");
        int[][] compareCases = new int[][]{{1, 2}, {2, 1}, {3, 3}};
        long[] left = new long[]{1L, 2L, 3L};
        long[] right = new long[]{2L, 1L, 3L};
        for (int i = 0; i < compareCases.length; i++) {
            GraphEvaluator.Result result = GraphEvaluator.evaluate(compareMethod,
                    ExecutionState.Value.ofLong(left[i]),
                    ExecutionState.Value.ofLong(right[i]));
            check(result.isReturned()
                            && result.getReturnValue().getIntValue()
                            == Long.compare(left[i], right[i]),
                    "lcmp(" + left[i] + "," + right[i] + ") matches the JVM: "
                            + result.describe());
        }
    }

    // ------------------------------------------------------------------
    // Operand stack
    // ------------------------------------------------------------------

    private static void testStackOps() throws Exception {
        ClassNode cn = newClass("isr/gen/EvalStack");
        MethodNode dup = staticMethod("doubleIt", "(I)I");
        dup.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        dup.instructions.add(new InsnNode(Opcodes.DUP));
        dup.instructions.add(new InsnNode(Opcodes.IADD));
        dup.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(dup);

        MethodNode dup2 = staticMethod("doubleLong", "(J)J");
        dup2.instructions.add(new VarInsnNode(Opcodes.LLOAD, 0));
        dup2.instructions.add(new InsnNode(Opcodes.DUP2));
        dup2.instructions.add(new InsnNode(Opcodes.LADD));
        dup2.instructions.add(new InsnNode(Opcodes.LRETURN));
        cn.methods.add(dup2);

        MethodNode swap = staticMethod("swappedSub", "(II)I");
        swap.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        swap.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        swap.instructions.add(new InsnNode(Opcodes.SWAP));
        swap.instructions.add(new InsnNode(Opcodes.ISUB));
        swap.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(swap);

        Class<?> javaType = define(cn);

        GraphEvaluator.Result duplicated = GraphEvaluator.evaluate(
                parse(cn, "doubleIt", "(I)I"), ExecutionState.Value.ofInt(21));
        check(duplicated.isReturned() && duplicated.getReturnValue().getIntValue() == 42,
                "dup doubles the value: " + duplicated.describe());

        GraphEvaluator.Result wide = GraphEvaluator.evaluate(
                parse(cn, "doubleLong", "(J)J"), ExecutionState.Value.ofLong(1234567890123L));
        check(wide.isReturned()
                        && wide.getReturnValue().getLongValue() == 2469135780246L,
                "dup2 doubles the long: " + wide.describe());

        int a = 3;
        int b = 10;
        int truth = ((Integer) javaType.getMethod("swappedSub",
                new Class<?>[]{int.class, int.class})
                .invoke(null, new Object[]{Integer.valueOf(a), Integer.valueOf(b)}))
                .intValue();
        GraphEvaluator.Result swapped = GraphEvaluator.evaluate(
                parse(cn, "swappedSub", "(II)I"),
                ExecutionState.Value.ofInt(a), ExecutionState.Value.ofInt(b));
        check(swapped.isReturned() && swapped.getReturnValue().getIntValue() == truth,
                "swap+sub matches the JVM: " + swapped.describe());
    }

    // ------------------------------------------------------------------
    // Instance method ('this' binding)
    // ------------------------------------------------------------------

    private static void testInstanceMethod() throws Exception {
        ClassNode cn = newClass("isr/gen/EvalInstance");
        MethodNode ctor = new MethodNode(Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        ctor.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        ctor.instructions.add(new MethodInsnNode(Opcodes.INVOKESPECIAL,
                "java/lang/Object", "<init>", "()V", false));
        ctor.instructions.add(new InsnNode(Opcodes.RETURN));
        cn.methods.add(ctor);

        LabelNode nonNull = new LabelNode();
        MethodNode plusOne = new MethodNode(Opcodes.ACC_PUBLIC, "plusOne", "(I)I",
                null, null);
        plusOne.instructions.add(new VarInsnNode(Opcodes.ALOAD, 0));
        plusOne.instructions.add(new JumpInsnNode(Opcodes.IFNONNULL, nonNull));
        plusOne.instructions.add(new InsnNode(Opcodes.ICONST_M1));
        plusOne.instructions.add(new InsnNode(Opcodes.IRETURN));
        plusOne.instructions.add(nonNull);
        plusOne.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        plusOne.instructions.add(new InsnNode(Opcodes.ICONST_1));
        plusOne.instructions.add(new InsnNode(Opcodes.IADD));
        plusOne.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(plusOne);

        Class<?> javaType = define(cn);
        Object instance = javaType.getDeclaredConstructor().newInstance();
        int truth = ((Integer) javaType.getMethod("plusOne", new Class<?>[]{int.class})
                .invoke(instance, new Object[]{Integer.valueOf(41)})).intValue();

        GraphEvaluator.Result result = GraphEvaluator.evaluate(
                parse(cn, "plusOne", "(I)I"), ExecutionState.Value.ofInt(41));
        check(result.isReturned(), "instance method returns: " + result.describe());
        checkEquals(truth, result.getReturnValue().getIntValue(),
                "instance method matches the JVM (this is bound)");
    }

    // ------------------------------------------------------------------
    // Budget
    // ------------------------------------------------------------------

    private static void testBudget() throws Exception {
        IsrMethod method = parse(loopClass(), "sumTo", "(I)I");
        GraphEvaluator.Result result = GraphEvaluator.evaluate(
                GraphLoader.load(method), 40, ExecutionState.Value.ofInt(100000));
        check(result.isBudgetExhausted(),
                "step budget stops the loop: " + result.describe());
        checkEquals(40, result.getSteps(), "exactly the budgeted steps ran");
        check(!result.isReturned(), "budget exhaustion is not a return");
    }

    // ------------------------------------------------------------------
    // Unsupported opcodes
    // ------------------------------------------------------------------

    private static void testUnsupported() throws Exception {
        ClassNode cn = newClass("isr/gen/EvalUnsupported");
        MethodNode stdout = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "stdout", "()Ljava/lang/Object;", null, null);
        stdout.instructions.add(new FieldInsnNode(Opcodes.GETSTATIC,
                "java/lang/System", "out", "Ljava/io/PrintStream;"));
        stdout.instructions.add(new InsnNode(Opcodes.ARETURN));
        cn.methods.add(stdout);

        MethodNode call = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "call", "()J", null, null);
        call.instructions.add(new MethodInsnNode(Opcodes.INVOKESTATIC,
                "java/lang/System", "currentTimeMillis", "()J", false));
        call.instructions.add(new InsnNode(Opcodes.LRETURN));
        cn.methods.add(call);

        IsrMethod fieldRead = parse(cn, "stdout", "()Ljava/lang/Object;");
        GraphEvaluator.Result fieldResult = GraphEvaluator.evaluate(fieldRead);
        check(fieldResult.isUnsupported(),
                "field access is unsupported: " + fieldResult.describe());
        check(fieldResult.getFailureReason() != null
                        && fieldResult.getFailureReason().contains("GETSTATIC"),
                "reason names the opcode: " + fieldResult.getFailureReason());
        checkEquals(bciOf(fieldRead, Opcodes.GETSTATIC, 0),
                fieldResult.getFailureBci(), "failure reports the exact BCI");

        GraphEvaluator.Result callResult = GraphEvaluator.evaluate(
                parse(cn, "call", "()J"));
        check(callResult.isUnsupported()
                        && callResult.getFailureReason().contains("INVOKESTATIC"),
                "method invocation is unsupported: " + callResult.describe());
    }

    // ------------------------------------------------------------------
    // No code
    // ------------------------------------------------------------------

    private static void testNoCode() throws Exception {
        ClassNode cn = newClass("isr/gen/EvalAbstract");
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_SUPER;
        cn.methods.add(new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT,
                "size", "()I", null, null));

        IsrMethod method = parse(cn, "size", "()I");
        GraphLoader.Graph graph = GraphLoader.load(method);
        check(graph.getStatus() == GraphLoader.Status.NO_CODE,
                "abstract method loads as NO_CODE");
        check(!graph.isUsable(), "NO_CODE graph is not usable");
        check(graph.getBlocks().isEmpty(), "NO_CODE graph has no block");

        GraphEvaluator.Result result = GraphEvaluator.evaluate(method);
        check(result.isUnsupported(), "evaluating NO_CODE is unsupported: "
                + result.describe());
        check(result.getFailureReason() != null
                        && result.getFailureReason().contains("no code"),
                "reason mentions the missing code");
    }

    // ------------------------------------------------------------------
    // athrow
    // ------------------------------------------------------------------

    private static void testAthrowNull() throws Exception {
        ClassNode cn = newClass("isr/gen/EvalAthrow");
        MethodNode boom = staticMethod("boom", "()V");
        boom.instructions.add(new InsnNode(Opcodes.ACONST_NULL));
        boom.instructions.add(new InsnNode(Opcodes.ATHROW));
        cn.methods.add(boom);
        Class<?> javaType = define(cn);

        GraphEvaluator.Result result = GraphEvaluator.evaluate(parse(cn, "boom", "()V"));
        check(result.isThrew(), "athrow null escapes: " + result.describe());
        checkEquals("java/lang/NullPointerException", result.getExceptionType(),
                "athrow null throws NullPointerException");

        String jvmType = null;
        try {
            javaType.getMethod("boom").invoke(null);
        } catch (java.lang.reflect.InvocationTargetException e) {
            jvmType = e.getCause().getClass().getName();
        }
        checkEquals("java.lang.NullPointerException", jvmType,
                "the JVM throws the same type");
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    private static void testDeterminism() throws Exception {
        IsrMethod method = parse(loopClass(), "sumTo", "(I)I");
        GraphEvaluator.Result first = GraphEvaluator.evaluate(method,
                ExecutionState.Value.ofInt(20));
        GraphEvaluator.Result second = GraphEvaluator.evaluate(method,
                ExecutionState.Value.ofInt(20));
        check(first.isReturned() && second.isReturned(), "both runs return");
        checkEquals(first.getReturnValue(), second.getReturnValue(),
                "both runs return the same value");
        check(first.getTraceText().equals(second.getTraceText()),
                "both runs produce an identical trace");
        check(first.getBlockOrder().equals(second.getBlockOrder()),
                "both runs dispatch the same blocks");
        checkEquals(first.getSteps(), second.getSteps(), "both runs use the same steps");

        GraphEvaluator.Result other = GraphEvaluator.evaluate(method,
                ExecutionState.Value.ofInt(21));
        check(!first.getTraceText().equals(other.getTraceText()),
                "different inputs produce a different trace");
    }

    // ------------------------------------------------------------------
    // Scheduler
    // ------------------------------------------------------------------

    private static void testScheduler() throws Exception {
        Scheduler scheduler = new Scheduler(0);
        scheduler.schedule(1);
        scheduler.schedule(2);
        checkEquals(3, scheduler.getPendingCount(), "three blocks are queued");
        checkEquals(0, scheduler.next(), "FIFO order: 0");
        checkEquals(1, scheduler.next(), "FIFO order: 1");
        checkEquals(2, scheduler.next(), "FIFO order: 2");
        check(!scheduler.hasNext(), "worklist is drained");
        checkEquals("[0, 1, 2]", scheduler.getHistory().toString(),
                "dispatch history is deterministic");

        Scheduler limited = new Scheduler(5, 1);
        checkEquals(5, limited.next(), "first dispatch is allowed");
        check(!limited.schedule(6), "dispatch limit rejects the next block");
        check(limited.isExhausted(), "scheduler reports exhaustion");
    }

    // ------------------------------------------------------------------
    // SDG evidence
    // ------------------------------------------------------------------

    private static void testSdgEvidence() throws Exception {
        ClassNode cn = loopClass();
        IsrMethod method = parse(cn, "sumTo", "(I)I");
        SdgGraph sdg = SdgBuilder.build(method);
        check(sdg.getStatus() == SdgGraph.Status.OK, "SDG is available for the fixture");

        GraphLoader.Graph graph = GraphLoader.load(method, sdg);
        check(graph.isUsable(), "graph with SDG evidence is usable");
        checkEquals(sdg.getNodeCount(), graph.getSdgNodeCount(),
                "SDG node count is recorded as evidence");
        checkEquals("OK", graph.getSdgStatus(), "SDG status is recorded");
        boolean noted = false;
        for (String note : graph.getNotes()) {
            if (note.contains("sdg evidence")) {
                noted = true;
            }
        }
        check(noted, "notes explain that the SDG is evidence only");

        GraphEvaluator.Result result = GraphEvaluator.evaluate(graph,
                ExecutionState.Value.ofInt(5));
        check(result.isReturned() && result.getReturnValue().getIntValue() == 15,
                "evaluation stays CFG-driven: " + result.describe());
        checkEquals(sdg.getNodeCount(), result.getSdgNodeCount(),
                "result keeps the SDG evidence count");
    }

    // ------------------------------------------------------------------
    // Fixtures
    // ------------------------------------------------------------------

    private static ClassNode linearClass() {
        ClassNode cn = newClass("isr/gen/EvalLinear");
        MethodNode mn = staticMethod("mix", "(II)I");
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_3));
        mn.instructions.add(new InsnNode(Opcodes.IMUL));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, 7));
        mn.instructions.add(new InsnNode(Opcodes.ISUB));
        mn.instructions.add(new InsnNode(Opcodes.IADD));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);
        return cn;
    }

    private static ClassNode loopClass() {
        ClassNode cn = newClass("isr/gen/EvalLoop");
        MethodNode mn = staticMethod("sumTo", "(I)I");
        LabelNode header = new LabelNode();
        LabelNode exit = new LabelNode();
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 1));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_1));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 2));
        mn.instructions.add(header);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 2));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new JumpInsnNode(Opcodes.IF_ICMPGT, exit));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 2));
        mn.instructions.add(new InsnNode(Opcodes.IADD));
        mn.instructions.add(new VarInsnNode(Opcodes.ISTORE, 1));
        mn.instructions.add(new IincInsnNode(2, 1));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, header));
        mn.instructions.add(exit);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);
        return cn;
    }

    private static MethodNode tableSwitchMethod() {
        MethodNode mn = staticMethod("classify", "(I)I");
        LabelNode l0 = new LabelNode();
        LabelNode l1 = new LabelNode();
        LabelNode l2 = new LabelNode();
        LabelNode dflt = new LabelNode();
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new TableSwitchInsnNode(0, 2, dflt, l0, l1, l2));
        mn.instructions.add(l0);
        mn.instructions.add(new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, 10));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(l1);
        mn.instructions.add(new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, 20));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(l2);
        mn.instructions.add(new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, 30));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(dflt);
        mn.instructions.add(new InsnNode(Opcodes.ICONST_M1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        return mn;
    }

    private static MethodNode lookupSwitchMethod() {
        MethodNode mn = staticMethod("lookup", "(I)I");
        LabelNode k1 = new LabelNode();
        LabelNode k2 = new LabelNode();
        LabelNode dflt = new LabelNode();
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new LookupSwitchInsnNode(dflt, new int[]{-5, 100},
                new LabelNode[]{k1, k2}));
        mn.instructions.add(k1);
        mn.instructions.add(new InsnNode(Opcodes.ICONST_1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(k2);
        mn.instructions.add(new InsnNode(Opcodes.ICONST_2));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(dflt);
        mn.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        return mn;
    }

    private static MethodNode guardedDivMethod(String name, String caughtType,
                                               int fallback) {
        MethodNode mn = staticMethod(name, "(II)I");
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
        mn.instructions.add(new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH,
                fallback));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler, caughtType));
        return mn;
    }

    private static MethodNode rawDivMethod() {
        MethodNode mn = staticMethod("rawDiv", "(II)I");
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IDIV));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        return mn;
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

    private static MethodNode staticMethod(String name, String descriptor) {
        return new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, name,
                descriptor, null, null);
    }

    private static byte[] toBytes(ClassNode cn) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES
                | ClassWriter.COMPUTE_MAXS) {
            @Override
            protected String getCommonSuperClass(String type1, String type2) {
                return "java/lang/Object";
            }
        };
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static Class<?> define(ClassNode cn) throws Exception {
        byte[] bytes = toBytes(cn);
        String binaryName = cn.name.replace('/', '.');
        return new FixtureLoader().define(binaryName, bytes);
    }

    private static IsrMethod parse(ClassNode cn, String name, String descriptor)
            throws Exception {
        IsrClassFile classFile = IsrClassParser.parse(toBytes(cn));
        IsrMethod method = classFile.findMethod(name, descriptor);
        if (method == null) {
            throw new IllegalStateException("method not found: " + name + descriptor);
        }
        return method;
    }

    private static int callInt(Class<?> type, String name, Class<?>[] params,
                               Object[] args) throws Exception {
        return ((Integer) type.getMethod(name, params).invoke(null, args)).intValue();
    }

    private static int bciOf(IsrMethod method, int opcode, int occurrence) {
        int seen = 0;
        for (int i = 0; i < method.getInstructions().size(); i++) {
            IsrInstruction instruction = method.getInstructions().get(i);
            if (instruction.getOpcode() == opcode) {
                if (seen == occurrence) {
                    return instruction.getBci();
                }
                seen++;
            }
        }
        throw new IllegalStateException("opcode " + opcode + " occurrence "
                + occurrence + " not found in " + method);
    }

    // ------------------------------------------------------------------
    // Harness
    // ------------------------------------------------------------------

    private interface Body {
        void run() throws Exception;
    }

    private static final class FixtureLoader extends ClassLoader {
        private FixtureLoader() {
            super(IsrGraphSelfTest.class.getClassLoader());
        }

        private Class<?> define(String name, byte[] bytes) {
            return defineClass(name, bytes, 0, bytes.length);
        }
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
