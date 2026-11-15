package com.kbox.isr.contract;

import com.kbox.isr.frontend.IsrClassFile;
import com.kbox.isr.frontend.IsrClassParser;
import com.kbox.isr.frontend.IsrMethod;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;

/**
 * P4 self-test for the semantic preservation contract.
 *
 * <p>No JUnit: every assertion prints [PASS] / [FAIL] and the process exits
 * with code 1 when anything fails. Fixtures are ASM-generated classes plus one
 * real javac-compiled class (this test), so the evidence is produced at run
 * time and does not depend on pre-built artifacts.</p>
 */
public final class IsrContractSelfTest {

    private static int passCount;
    private static int failCount;

    public static void main(String[] args) {
        run("contract-digest-determinism", new Body() {
            public void run() throws Exception {
                testDigestDeterminism();
            }
        });
        run("contract-digest-distinguishes", new Body() {
            public void run() throws Exception {
                testDigestDistinguishes();
            }
        });
        run("contract-seal-verify-pass", new Body() {
            public void run() throws Exception {
                testSealAndVerifyPass();
            }
        });
        run("contract-verify-fail", new Body() {
            public void run() throws Exception {
                testVerifyFail();
            }
        });
        run("contract-control-shape-relaxation", new Body() {
            public void run() throws Exception {
                testControlShapeRelaxation();
            }
        });
        run("contract-core-category-rejected", new Body() {
            public void run() throws Exception {
                testCoreCategoryRejected();
            }
        });
        run("contract-no-code", new Body() {
            public void run() throws Exception {
                testNoCode();
            }
        });
        run("contract-try-catch", new Body() {
            public void run() throws Exception {
                testTryCatch();
            }
        });
        run("contract-javac-class", new Body() {
            public void run() throws Exception {
                testJavacCompiledClass();
            }
        });
        run("contract-null-candidate", new Body() {
            public void run() throws Exception {
                testNullCandidate();
            }
        });
        run("contract-det-serialization", new Body() {
            public void run() throws Exception {
                testDeterministicSerialization();
            }
        });

        System.out.println();
        System.out.println("ISR-X P4 SelfTest: PASS=" + passCount + " FAIL=" + failCount);
        if (failCount > 0) {
            System.exit(1);
        }
    }

    // ------------------------------------------------------------------
    // Digest determinism and discrimination
    // ------------------------------------------------------------------

    private static void testDigestDeterminism() throws Exception {
        byte[] first = classBytes(ifElseClass());
        byte[] second = classBytes(ifElseClass());
        IsrMethod m1 = IsrClassParser.parse(first).findMethod("pick", "(I)I");
        IsrMethod m2 = IsrClassParser.parse(second).findMethod("pick", "(I)I");
        check(m1 != null && m2 != null, "fixture method parsed");
        if (m1 == null || m2 == null) {
            return;
        }

        SemanticDigest d1 = SemanticDigest.of(m1);
        SemanticDigest d2 = SemanticDigest.of(m2);
        check(d1.getStatus() == SemanticDigest.Status.OK, "digest status is OK");
        check(d1.getHex().equals(d2.getHex()), "two analyses yield the same hash");
        check(d1.getCanonicalText().equals(d2.getCanonicalText()),
                "two analyses yield the same canonical text");
        checkEquals(64, d1.getHex().length(), "hash is 64 hex characters");
        check(d1.getCanonicalText().startsWith("SIGNATURE|descriptor|"),
                "canonical text starts with the signature category");
        checkEquals("(I)I", d1.getFactValue("descriptor"), "descriptor fact recorded");
        check(d1.getFacts().size() > 30, "digest carries a rich fact set");
        check(d1.getProblems().isEmpty(), "OK digest has no problems");
    }

    private static void testDigestDistinguishes() throws Exception {
        IsrMethod ifElse = parseMethod(ifElseClass(), "pick", "(I)I");
        IsrMethod loop = parseMethod(loopClass(), "sum", "(I)I");
        SemanticDigest d1 = SemanticDigest.of(ifElse);
        SemanticDigest d2 = SemanticDigest.of(loop);
        check(!d1.getHex().equals(d2.getHex()), "different methods hash differently");
        check(!d1.getMethodKey().equals(d2.getMethodKey()), "method keys differ");
        checkEquals("1", d1.getFactValue("instruction.CONDITIONAL"),
                "if/else contains one conditional branch");
        checkEquals("1", d2.getFactValue("instruction.CONDITIONAL"),
                "loop contains one conditional branch");
        checkEquals("0", d1.getFactValue("instruction.SWITCH"),
                "if/else contains no switch");
        checkEquals("true", d2.getFactValue("loop"), "loop is detected");
    }

    // ------------------------------------------------------------------
    // Seal and verify
    // ------------------------------------------------------------------

    private static void testSealAndVerifyPass() throws Exception {
        IsrMethod method = parseMethod(ifElseClass(), "pick", "(I)I");
        SemanticDigest digest = SemanticDigest.of(method);
        SemanticContract contract = SemanticContract.seal(digest);

        check(contract.getStatus() == SemanticContract.Status.SEALED,
                "usable baseline seals a contract");
        checkEquals(digest.getFacts().size(), contract.getClauseCount(),
                "every fact becomes a clause");
        checkEquals(contract.getClauseCount(), contract.getEnforcedClauseCount(),
                "strict contract enforces every clause");
        check(contract.getObservedCategories().isEmpty(),
                "strict contract observes no category");
        check(contract.format().startsWith("CONTRACT pick(I)I SEALED"),
                "contract text has the expected header");

        ContractValidator.Result contractCheck = ContractValidator.validate(contract);
        check(contractCheck.isValid(), "contract validates: " + contractCheck.format());
        check(contractCheck.getCheckCount() >= 12,
                "contract validator runs the full check set");

        SemanticContract.Verification verification = contract.verify(digest);
        check(verification.isPassed(), "identical digest passes: "
                + verification.format());
        checkEquals(0, verification.getFailureCount(), "no clause fails");
        checkEquals(0, verification.getIgnoredCount(), "no clause is ignored");
        checkEquals(contract.getClauseCount(), verification.getResults().size(),
                "every clause produces a result");
        check(verification.getProblems().isEmpty(),
                "passing verification has no problems");

        ContractValidator.Result verificationCheck =
                ContractValidator.validateVerification(contract, verification);
        check(verificationCheck.isValid(),
                "verification validates: " + verificationCheck.format());
    }

    private static void testVerifyFail() throws Exception {
        IsrMethod baseline = parseMethod(ifElseClass(), "pick", "(I)I");
        IsrMethod other = parseMethod(wideClass(), "pick", "(J)J");
        SemanticContract contract = SemanticContract.seal(SemanticDigest.of(baseline));

        SemanticContract.Verification verification =
                contract.verify(SemanticDigest.of(other));
        check(verification.getOutcome() == SemanticContract.Outcome.FAIL,
                "different method fails verification");
        check(verification.getFailureCount() > 0, "at least one clause fails");
        check(!verification.getProblems().isEmpty(), "failure reasons are recorded");
        checkFailedClause(verification, "descriptor", SemanticDigest.Category.SIGNATURE);

        ContractValidator.Result check =
                ContractValidator.validateVerification(contract, verification);
        check(check.isValid(), "failing verification is still consistent: "
                + check.format());
    }

    private static void testControlShapeRelaxation() throws Exception {
        IsrMethod ifElse = parseMethod(ifElseClass(), "pick", "(I)I");
        IsrMethod switched = parseMethod(switchClass(), "pick", "(I)I");

        SemanticDigest baseline = SemanticDigest.of(ifElse);
        SemanticDigest candidate = SemanticDigest.of(switched);
        checkEquals("1", baseline.getFactValue("instruction.CONDITIONAL"),
                "baseline uses a conditional branch");
        checkEquals("1", candidate.getFactValue("instruction.SWITCH"),
                "candidate uses a switch");
        checkEquals(baseline.getFactValue("effect.VIRTUAL_CALL"),
                candidate.getFactValue("effect.VIRTUAL_CALL"),
                "both variants have the same call effect count");
        checkEquals(baseline.getFactValue("allocations"),
                candidate.getFactValue("allocations"),
                "both variants allocate the same number of objects");

        SemanticContract strict = SemanticContract.seal(baseline);
        check(strict.verify(candidate).getOutcome() == SemanticContract.Outcome.FAIL,
                "strict contract rejects a different control shape");

        SemanticContract relaxed = SemanticContract.seal(baseline,
                EnumSet.of(SemanticDigest.Category.CONTROL_SHAPE));
        checkEquals(1, relaxed.getObservedCategories().size(),
                "one category is observed-only");
        check(relaxed.getEnforcedClauseCount() < relaxed.getClauseCount(),
                "observed-only clauses are not enforced");

        SemanticContract.Verification verification = relaxed.verify(candidate);
        check(verification.isPassed(), "relaxed contract accepts the same semantics: "
                + verification.format());
        check(verification.getIgnoredCount() > 0, "observed-only clauses are reported");
        check(ContractValidator.validate(relaxed).isValid(),
                "relaxed contract is still valid");
    }

    private static void testCoreCategoryRejected() throws Exception {
        IsrMethod method = parseMethod(ifElseClass(), "pick", "(I)I");
        SemanticDigest digest = SemanticDigest.of(method);

        expectIllegalArgument("SIGNATURE exemption", digest,
                EnumSet.of(SemanticDigest.Category.SIGNATURE));
        expectIllegalArgument("EFFECT_PROFILE exemption", digest,
                EnumSet.of(SemanticDigest.Category.EFFECT_PROFILE));
        expectIllegalArgument("EFFECT_TARGETS exemption", digest,
                EnumSet.of(SemanticDigest.Category.EFFECT_TARGETS));

        try {
            SemanticContract.seal(null);
            check(false, "sealing without a baseline is rejected");
        } catch (IllegalArgumentException expected) {
            check(true, "sealing without a baseline is rejected");
        }
    }

    // ------------------------------------------------------------------
    // Degenerate inputs
    // ------------------------------------------------------------------

    private static void testNoCode() throws Exception {
        IsrMethod method = parseMethod(abstractClass(), "abstractMethod", "()V");
        SemanticDigest digest = SemanticDigest.of(method);
        check(digest.getStatus() == SemanticDigest.Status.NO_CODE,
                "abstract method yields a NO_CODE digest");

        SemanticContract contract = SemanticContract.seal(digest);
        check(contract.getStatus() == SemanticContract.Status.NOT_APPLICABLE,
                "NO_CODE baseline yields NOT_APPLICABLE");
        checkEquals(0, contract.getClauseCount(), "no clauses are sealed");

        ContractValidator.Result check = ContractValidator.validate(contract);
        check(check.isValid(), "NOT_APPLICABLE contract validates: " + check.format());

        SemanticContract.Verification verification = contract.verify(digest);
        check(verification.getOutcome() == SemanticContract.Outcome.NOT_PROVEN,
                "nothing can be proven for a method without code");
        check(!verification.getProblems().isEmpty(), "reason is recorded");
    }

    private static void testNullCandidate() throws Exception {
        IsrMethod method = parseMethod(ifElseClass(), "pick", "(I)I");
        SemanticContract contract = SemanticContract.seal(SemanticDigest.of(method));
        SemanticContract.Verification verification = contract.verify(null);
        check(verification.getOutcome() == SemanticContract.Outcome.NOT_PROVEN,
                "null candidate is NOT_PROVEN");
        check(!verification.getProblems().isEmpty(), "null candidate reason is recorded");
        check(ContractValidator.validateVerification(contract, verification).isValid(),
                "NOT_PROVEN verification is consistent");
    }

    private static void testTryCatch() throws Exception {
        IsrMethod method = parseMethod(tryCatchClass(), "divide", "(I)I");
        SemanticDigest digest = SemanticDigest.of(method);
        check(digest.getStatus() == SemanticDigest.Status.OK,
                "try/catch fixture digest is OK");
        String handlers = digest.getFactValue("handlerTypes");
        check(handlers.contains("java/lang/ArithmeticException"),
                "handler type is recorded: " + handlers);
        checkEquals("1", digest.getFactValue("tryCatchEntries"),
                "one exception table entry is recorded");
        check(parseLong(digest.getFactValue("throwingInstructions")) >= 1,
                "throwing instruction is recorded");

        SemanticContract contract = SemanticContract.seal(digest);
        check(contract.verify(digest).isPassed(), "try/catch method verifies against itself");
        check(ContractValidator.validate(contract).isValid(),
                "try/catch contract is valid");
    }

    private static void testJavacCompiledClass() throws Exception {
        InputStream in = IsrContractSelfTest.class.getResourceAsStream(
                "/com/kbox/isr/contract/IsrContractSelfTest.class");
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
        SemanticDigest digest = SemanticDigest.of(method);
        check(digest.getStatus() == SemanticDigest.Status.OK,
                "javac method digest is OK");
        SemanticContract contract = SemanticContract.seal(digest);
        check(contract.getClauseCount() > 0, "javac contract has clauses");
        check(contract.verify(digest).isPassed(), "javac contract verifies against itself");
        check(ContractValidator.validate(contract).isValid(),
                "javac contract is valid");
    }

    // ------------------------------------------------------------------
    // Deterministic formatting
    // ------------------------------------------------------------------

    private static void testDeterministicSerialization() throws Exception {
        IsrMethod method = parseMethod(ifElseClass(), "pick", "(I)I");
        SemanticDigest digest = SemanticDigest.of(method);
        SemanticContract contract = SemanticContract.seal(digest);
        SemanticContract.Verification verification = contract.verify(digest);

        String first = contract.format();
        String second = SemanticContract.seal(SemanticDigest.of(method)).format();
        check(first.equals(second), "contract text is deterministic");
        check(first.contains("sha256=" + digest.getHex()), "contract records the hash");
        check(first.contains("\nC descriptor SIGNATURE ENFORCED expected=(I)I"),
                "clause lines are canonical");

        String v1 = verification.format();
        String v2 = contract.verify(SemanticDigest.of(method)).format();
        check(v1.equals(v2), "verification text is deterministic");
        check(v1.startsWith("VERIFY PASS"), "verification text starts with the outcome");
        check(v1.contains("\nR descriptor SIGNATURE ENFORCED PASS"),
                "result lines are canonical");
    }

    // ------------------------------------------------------------------
    // Fixtures
    // ------------------------------------------------------------------

    private static ClassNode ifElseClass() {
        ClassNode cn = newClass("isr/gen/ContractIf");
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
        return cn;
    }

    private static ClassNode switchClass() {
        ClassNode cn = newClass("isr/gen/ContractSwitch");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "pick", "(I)I", null, null);
        LabelNode zero = new LabelNode();
        LabelNode other = new LabelNode();
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new TableSwitchInsnNode(0, 0, other,
                new LabelNode[]{zero}));
        mn.instructions.add(zero);
        mn.instructions.add(new InsnNode(Opcodes.ICONST_1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(other);
        mn.instructions.add(new InsnNode(Opcodes.ICONST_2));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);
        return cn;
    }

    private static ClassNode loopClass() {
        ClassNode cn = newClass("isr/gen/ContractLoop");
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
        mn.instructions.add(new org.objectweb.asm.tree.IincInsnNode(1, 1));
        mn.instructions.add(new JumpInsnNode(Opcodes.GOTO, header));
        mn.instructions.add(exit);
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        cn.methods.add(mn);
        return cn;
    }

    private static ClassNode wideClass() {
        ClassNode cn = newClass("isr/gen/ContractWide");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "pick", "(J)J", null, null);
        mn.instructions.add(new VarInsnNode(Opcodes.LLOAD, 0));
        mn.instructions.add(new InsnNode(Opcodes.LRETURN));
        cn.methods.add(mn);
        return cn;
    }

    private static ClassNode abstractClass() {
        ClassNode cn = newClass("isr/gen/ContractAbstract");
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER | Opcodes.ACC_ABSTRACT;
        cn.methods.add(new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT,
                "abstractMethod", "()V", null, null));
        return cn;
    }

    private static ClassNode tryCatchClass() {
        ClassNode cn = newClass("isr/gen/ContractTryCatch");
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "divide", "(I)I", null, null);
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();
        mn.instructions.add(start);
        mn.instructions.add(new InsnNode(Opcodes.ICONST_1));
        mn.instructions.add(new VarInsnNode(Opcodes.ILOAD, 0));
        mn.instructions.add(new InsnNode(Opcodes.IDIV));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.instructions.add(end);
        mn.instructions.add(handler);
        mn.instructions.add(new VarInsnNode(Opcodes.ASTORE, 1));
        mn.instructions.add(new InsnNode(Opcodes.ICONST_M1));
        mn.instructions.add(new InsnNode(Opcodes.IRETURN));
        mn.tryCatchBlocks.add(new TryCatchBlockNode(start, end, handler,
                "java/lang/ArithmeticException"));
        cn.methods.add(mn);
        return cn;
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static void expectIllegalArgument(String label, SemanticDigest digest,
                                              EnumSet<SemanticDigest.Category> observed) {
        try {
            SemanticContract.seal(digest, observed);
            check(false, label + " is rejected");
        } catch (IllegalArgumentException expected) {
            check(expected.getMessage() != null
                            && expected.getMessage().contains(observed.iterator().next().name()),
                    label + " is rejected");
        }
    }

    private static void checkFailedClause(SemanticContract.Verification verification,
                                          String clauseId,
                                          SemanticDigest.Category category) {
        boolean found = false;
        boolean failed = false;
        for (int i = 0; i < verification.getResults().size(); i++) {
            SemanticContract.ClauseResult result = verification.getResults().get(i);
            if (result.getClauseId().equals(clauseId)) {
                found = true;
                failed = result.getCategory() == category
                        && result.getResult() == SemanticContract.ClauseResult.Result.FAIL;
            }
        }
        check(found, "clause " + clauseId + " is reported");
        check(failed, "clause " + clauseId + " fails with the expected category");
    }

    private static long parseLong(String value) {
        try {
            return value == null ? -1L : Long.parseLong(value);
        } catch (NumberFormatException e) {
            return -1L;
        }
    }

    private static byte[] classBytes(ClassNode cn) {
        ClassWriter cw = new ClassWriter(
                ClassWriter.COMPUTE_FRAMES | ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static IsrMethod parseMethod(ClassNode cn, String name,
                                         String descriptor) throws Exception {
        IsrClassFile classFile = IsrClassParser.parse(classBytes(cn));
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

    private static byte[] readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) >= 0) {
            out.write(buffer, 0, read);
        }
        in.close();
        return out.toByteArray();
    }

    private static void check(boolean condition, String message) {
        if (condition) {
            passCount++;
            System.out.println("[PASS] " + message);
        } else {
            failCount++;
            System.out.println("[FAIL] " + message);
        }
    }

    private static void checkEquals(int expected, int actual, String message) {
        check(expected == actual, message + " (expected=" + expected
                + " actual=" + actual + ")");
    }

    private static void checkEquals(Object expected, Object actual, String message) {
        boolean ok = expected == null ? actual == null : expected.equals(actual);
        check(ok, message + " (expected=" + expected + " actual=" + actual + ")");
    }

    private static void run(String name, Body body) {
        System.out.println("--- " + name + " ---");
        try {
            body.run();
        } catch (Throwable t) {
            failCount++;
            System.out.println("[FAIL] " + name + " threw " + t);
            t.printStackTrace(System.out);
        }
    }

    private interface Body {
        void run() throws Exception;
    }
}
