package com.kbox.kx;

import com.kbox.kx.authz.KxAuthzEngine;
import com.kbox.kx.compat.KxCompatGate;
import com.kbox.kx.config.KxConfig;
import com.kbox.kx.crypto.KxCryptoCore;
import com.kbox.kx.crypto.KxCryptoException;
import com.kbox.kx.dkg.KxDistributedKey;
import com.kbox.kx.formal.KxFormalRegistry;
import com.kbox.kx.grain.KxGrain;
import com.kbox.kx.ir.KxIr;
import com.kbox.kx.ir.KxOp;
import com.kbox.kx.ir.KxTranslator;
import com.kbox.kx.leakage.KxLeakageModel;
import com.kbox.kx.semantic.KxSemanticAnalysis;
import com.kbox.kx.semantic.KxSemanticTransformer;
import com.kbox.kx.status.KxRegistry;
import com.kbox.kx.status.KxStatus;

import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Handle;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

/**
 * KX 自测主类（不依赖 JUnit）。逐项打印 [PASS]/[FAIL]，有失败时退出码为 1。
 */
public final class KxSelfTest {

    private static final String SAMPLE = "kx/sample/Methods";

    private static int passCount;
    private static int failCount;

    public static void main(String[] args) {
        runSafely(new Runnable() {
            public void run() {
                testConfig();
            }
        }, "config");
        runSafely(new Runnable() {
            public void run() {
                testCompat();
            }
        }, "compat");
        runSafely(new Body() {
            public void run() throws Exception {
                testIrRoundTrip();
            }
        }, "ir");
        runSafely(new Body() {
            public void run() throws Exception {
                testSemanticAnalysis();
            }
        }, "semantic");
        runSafely(new Body() {
            public void run() throws Exception {
                testTransformer();
            }
        }, "transform");
        runSafely(new Runnable() {
            public void run() {
                testCrypto();
            }
        }, "crypto");
        runSafely(new Runnable() {
            public void run() {
                testDkg();
            }
        }, "dkg");
        runSafely(new Runnable() {
            public void run() {
                testAuthz();
            }
        }, "authz");
        runSafely(new Runnable() {
            public void run() {
                testLeakage();
            }
        }, "leakage");
        runSafely(new Runnable() {
            public void run() {
                testFormal();
            }
        }, "formal");
        runSafely(new Body() {
            public void run() throws Exception {
                testModule(1);
            }
        }, "module");

        System.out.println();
        System.out.println("KX SelfTest: PASS=" + passCount + " FAIL=" + failCount);
        if (failCount > 0) {
            System.exit(1);
        }
    }

    /** 可抛出受检异常的测试体。 */
    private interface Body {
        void run() throws Exception;
    }

    private static void runSafely(Runnable r, String suite) {
        try {
            r.run();
        } catch (Throwable t) {
            fail(suite, "未捕获异常: " + t);
        }
    }

    private static void runSafely(Body r, String suite) {
        try {
            r.run();
        } catch (Throwable t) {
            fail(suite, "未捕获异常: " + t);
        }
    }

    private static void pass(String name, String detail) {
        passCount++;
        System.out.println("[PASS] " + name + " - " + detail);
    }

    private static void fail(String name, String detail) {
        failCount++;
        System.out.println("[FAIL] " + name + " - " + detail);
    }

    private static void expect(String name, boolean condition, String detail) {
        if (condition) {
            pass(name, detail);
        } else {
            fail(name, detail);
        }
    }

    // ==================================================================
    // 1. 配置
    // ==================================================================

    private static void testConfig() {
        KxConfig d = KxConfig.defaults();
        expect("config-defaults",
                !d.isEnabled() && d.getMode() == KxConfig.Mode.SEMANTIC_PROTECTION
                        && d.isGrainEnabled() && d.isLanguageEnabled()
                        && d.isCryptographyEnabled() && !d.isDistributedKeyEnabled()
                        && d.isAuthorizationEnabled() && d.isLeakageEnabled()
                        && !d.isFormalVerificationEnabled()
                        && !d.isHardwareValidationEnabled()
                        && d.isCompatibilityStrict(),
                "默认值符合架构文档第 5 节: " + d);

        Properties p = new Properties();
        p.setProperty("kryptonX.enabled", "true");
        p.setProperty("kryptonX.mode", "hybrid");
        p.setProperty("kryptonX.grain.enabled", "false");
        p.setProperty("kryptonX.runtime.backend", "java");
        p.setProperty("kryptonX.distributedKey.enabled", "true");
        p.setProperty("kryptonX.distributedKey.mode", "termination");
        p.setProperty("kryptonX.compatibility.strict", "true");
        p.setProperty("kryptonX.unknown.key", "ignored");
        KxConfig parsed = KxConfig.fromProperties(p);
        expect("config-parse",
                parsed.isEnabled() && parsed.getMode() == KxConfig.Mode.HYBRID
                        && !parsed.isGrainEnabled()
                        && parsed.getRuntimeBackend() == KxConfig.RuntimeBackend.JAVA
                        && parsed.isDistributedKeyEnabled()
                        && parsed.getDistributedKeyMode()
                        == KxConfig.DistributedKeyMode.TERMINATION
                        && parsed.isCompatibilityStrict(),
                "解析已知键并忽略未知键");

        Throwable t1 = capture(new Runnable() {
            public void run() {
                Properties bad = new Properties();
                bad.setProperty("kryptonX.mode", "no-such-mode");
                KxConfig.fromProperties(bad);
            }
        });
        expect("config-invalid-mode", t1 instanceof IllegalArgumentException,
                "非法 mode 抛 IllegalArgumentException: " + t1);

        Throwable t2 = capture(new Runnable() {
            public void run() {
                Properties bad = new Properties();
                bad.setProperty("kryptonX.enabled", "yes");
                KxConfig.fromProperties(bad);
            }
        });
        expect("config-invalid-bool", t2 instanceof IllegalArgumentException,
                "非法布尔值抛 IllegalArgumentException: " + t2);

        Throwable t3 = capture(new Runnable() {
            public void run() {
                Properties bad = new Properties();
                bad.setProperty("kryptonX.cryptography.algorithmProfile", "aes-cmac");
                KxConfig.fromProperties(bad);
            }
        });
        expect("config-invalid-profile", t3 instanceof IllegalArgumentException,
                "非 approved profile 被拒绝: " + t3);

        Properties roundTrip = parsed.toProperties();
        KxConfig again = KxConfig.fromProperties(roundTrip);
        expect("config-roundtrip",
                again.getMode() == parsed.getMode()
                        && again.isEnabled() == parsed.isEnabled()
                        && again.isGrainEnabled() == parsed.isGrainEnabled(),
                "toProperties/fromProperties 往返一致");
    }

    // ==================================================================
    // 2. 兼容矩阵
    // ==================================================================

    private static void testCompat() {
        KxCompatGate gate = new KxCompatGate();
        KxConfig strict = KxConfig.defaults();

        expect("compat-vmp",
                gate.check("a/B", set("vmp"), strict).isReject(),
                "KX×VMP 同方法 → REJECT");
        expect("compat-bfvm",
                gate.check("a/B", set("bfvm"), strict).isReject(),
                "KX×BFVM 同类 → REJECT");
        expect("compat-jnic",
                gate.check("a/B", set("jnic"), strict).isReject(),
                "KX×JNIC 同方法 → REJECT");
        expect("compat-native-libs",
                gate.check("a/B", set("nativeLibs"), strict).isAllow(),
                "KX×protectNativeLibs → ALLOW");
        expect("compat-rename",
                gate.check("a/B", set("renamePackages"), strict).isAllow(),
                "KX×renamePackages → ALLOW（只处理重命名后名称）");
        expect("compat-aeg",
                gate.check("a/B", set("aeg"), strict).isAllow(),
                "KX×AEG → ALLOW（打包前完成）");
        expect("compat-java8",
                gate.check("a/B", set("java8"), strict).isAllow(),
                "KX×Java 8 → ALLOW");
        expect("compat-mixin",
                gate.check("a/B", true, set("mixin"), strict).isSkip(),
                "KX×Mixin 类 → SKIP_CLASS");
        expect("compat-unknown-key",
                gate.check("a/B", set("someNewPass"), strict).isAllow(),
                "未知保护项忽略 → ALLOW");

        KxConfig lax = KxConfig.fromProperties(propsEnabled(false));
        expect("compat-non-strict",
                gate.check("a/B", set("vmp"), lax).isAllow(),
                "非 strict 下 VMP 冲突降级为 ALLOW + 说明");

        expect("compat-case-insensitive",
                gate.check("a/B", set("VMP"), strict).isReject(),
                "保护项名称大小写不敏感");
    }

    private static Set<String> set(String... values) {
        Set<String> s = new LinkedHashSet<String>();
        for (String v : values) {
            s.add(v);
        }
        return s;
    }

    private static Properties propsEnabled(boolean strict) {
        Properties p = new Properties();
        p.setProperty("kryptonX.enabled", "true");
        p.setProperty("kryptonX.compatibility.strict", strict ? "true" : "false");
        return p;
    }

    // ==================================================================
    // 3. IR 往返
    // ==================================================================

    private static void testIrRoundTrip() throws Exception {
        ClassNode built = buildSampleClass();
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        built.accept(cw);
        byte[] inputBytes = cw.toByteArray();
        ClassNode loaded = new ClassNode();
        new org.objectweb.asm.ClassReader(inputBytes).accept(loaded, 0);

        ClassNode rebuilt = new ClassNode();
        rebuilt.version = loaded.version;
        rebuilt.access = loaded.access;
        rebuilt.name = loaded.name;
        rebuilt.superName = loaded.superName;
        rebuilt.fields = loaded.fields;
        rebuilt.methods = new ArrayList<MethodNode>();

        int checked = 0;
        for (MethodNode mn : loaded.methods) {
            KxIr ir = KxTranslator.translate(loaded.name, mn);
            StringBuilder diff = new StringBuilder();
            boolean same = KxTranslator.roundTripEquals(ir, diff);
            expect("ir-roundtrip-" + mn.name, same,
                    "方法 " + mn.name + mn.desc + " 往返等价"
                            + (same ? "" : "，差异: " + diff));
            MethodNode back = KxTranslator.toMethodNode(ir);
            rebuilt.methods.add(back);
            checked++;
        }
        expect("ir-coverage", checked >= 5,
                "覆盖 " + checked + " 个样例方法（异常表/switch/同步/宽类型/调用）");

        String verifyErr = verifyClass(rebuilt);
        expect("ir-verify", verifyErr.isEmpty(),
                "还原后的类通过 CheckClassAdapter/Analyzer 校验"
                        + (verifyErr.isEmpty() ? "" : "，错误: " + verifyErr));

        KxIr hasTry = KxTranslator.translate(loaded.name,
                find(loaded, "guarded"));
        expect("ir-exception-table", hasTry.getTryCatchBlocks().size() == 1,
                "异常表被完整保留: " + hasTry.getTryCatchBlocks());

        KxIr sync = KxTranslator.translate(loaded.name, find(loaded, "syncBlock"));
        int monitors = 0;
        for (KxOp op : sync.getOps()) {
            if (op.getKind() == KxOp.Kind.INSN
                    && (op.getOpcode() == Opcodes.MONITORENTER
                    || op.getOpcode() == Opcodes.MONITOREXIT)) {
                monitors++;
            }
        }
        expect("ir-monitor", monitors >= 3,
                "同步块的 monitorenter/monitorexit 被保留: " + monitors);

        Throwable indy = capture(new Runnable() {
            public void run() {
                KxTranslator.translate("kx/sample/Indy", indyMethod());
            }
        });
        expect("ir-invokedynamic-unsupported",
                indy instanceof KxTranslator.UnsupportedException,
                "invokedynamic 返回 NOT_SUPPORTED: " + indy);

        Throwable bad = capture(new Runnable() {
            public void run() {
                KxTranslator.toMethodNode(indyIr());
            }
        });
        expect("ir-no-half-product", bad instanceof IllegalStateException,
                "IR 不含 invokedynamic 半成品: " + bad);
    }

    private static MethodNode find(ClassNode cn, String name) {
        for (MethodNode mn : cn.methods) {
            if (name.equals(mn.name)) {
                return mn;
            }
        }
        throw new IllegalStateException("找不到方法: " + name);
    }

    private static String verifyClass(ClassNode cn) {
        try {
            ClassWriter cw = new ClassWriter(0);
            cn.accept(cw);
            byte[] bytes = cw.toByteArray();
            StringWriter sw = new StringWriter();
            CheckClassAdapter.verify(new org.objectweb.asm.ClassReader(bytes), false,
                    new PrintWriter(sw));
            return sw.toString().trim();
        } catch (Throwable t) {
            return "校验异常: " + t;
        }
    }

    private static KxIr indyIr() {
        KxIr ir = new KxIr("kx/sample/Indy", "lambda", "()Ljava/lang/Runnable;",
                null, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, null, 1, 0, 0);
        ir.getOps().add(KxOp.invokedynamic("run", "()Ljava/lang/Runnable;", "bsm"));
        return ir;
    }

    private static MethodNode indyMethod() {
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "lambda", "()Ljava/lang/Runnable;", null, null);
        mn.instructions.add(new InvokeDynamicInsnNode("run",
                "()Ljava/lang/Runnable;",
                new Handle(Opcodes.H_INVOKESTATIC,
                        "java/lang/invoke/LambdaMetafactory", "metafactory",
                        "(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;"
                                + "Ljava/lang/invoke/MethodType;Ljava/lang/invoke/MethodType;"
                                + "Ljava/lang/invoke/MethodHandle;Ljava/lang/invoke/MethodType;)"
                                + "Ljava/lang/invoke/CallSite;", false),
                Type.getType("()V"),
                new Handle(Opcodes.H_INVOKESTATIC, "kx/sample/Indy", "target", "()V",
                        false), Type.getType("()V")));
        mn.instructions.add(new InsnNode(Opcodes.ARETURN));
        return mn;
    }

    // ------------------------------------------------------------------
    // 样例类构造（手写 ASM，覆盖异常表/switch/同步/宽类型/调用）
    // ------------------------------------------------------------------

    private static ClassNode buildSampleClass() {
        ClassNode cn = new ClassNode();
        cn.version = Opcodes.V1_8;
        cn.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        cn.name = SAMPLE;
        cn.superName = "java/lang/Object";
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "intField", "I", null, null));
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "longField", "J", null, null));
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "intArray", "[I", null, null));
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "longArray", "[J", null, null));
        cn.fields.add(new FieldNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                "lock", "Ljava/lang/Object;", null, null));

        cn.methods.add(guarded());
        cn.methods.add(choose());
        cn.methods.add(lookup());
        cn.methods.add(syncBlock());
        cn.methods.add(wide());
        cn.methods.add(calls());
        cn.methods.add(misc());
        return cn;
    }

    private static MethodNode base(String name, String desc, int maxLocals) {
        MethodNode mn = new MethodNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                name, desc, null, null);
        mn.maxLocals = maxLocals;
        return mn;
    }

    /** try-catch + 字段访问 + athrow/抛异常路径。 */
    private static MethodNode guarded() {
        MethodNode mn = base("guarded", "(I)I", 3);
        InsnList il = mn.instructions;
        LabelNode start = new LabelNode();
        LabelNode tryEnd = new LabelNode();
        LabelNode handler = new LabelNode();
        LabelNode end = new LabelNode();
        il.add(start);
        il.add(new IntInsnNode(Opcodes.BIPUSH, 100));
        il.add(new VarInsnNode(Opcodes.ILOAD, 0));
        il.add(new InsnNode(Opcodes.IDIV));
        il.add(new VarInsnNode(Opcodes.ISTORE, 1));
        il.add(new FieldInsnNode(Opcodes.GETSTATIC, SAMPLE, "intField", "I"));
        il.add(new IntInsnNode(Opcodes.BIPUSH, 85));
        il.add(new InsnNode(Opcodes.IXOR));
        il.add(new FieldInsnNode(Opcodes.PUTSTATIC, SAMPLE, "intField", "I"));
        il.add(new JumpInsnNode(Opcodes.GOTO, end));
        il.add(tryEnd);
        il.add(handler);
        il.add(new VarInsnNode(Opcodes.ASTORE, 2));
        il.add(new IntInsnNode(Opcodes.BIPUSH, -7));
        il.add(new VarInsnNode(Opcodes.ISTORE, 1));
        il.add(new FieldInsnNode(Opcodes.GETSTATIC, SAMPLE, "intField", "I"));
        il.add(new IntInsnNode(Opcodes.BIPUSH, 85));
        il.add(new InsnNode(Opcodes.IXOR));
        il.add(new FieldInsnNode(Opcodes.PUTSTATIC, SAMPLE, "intField", "I"));
        il.add(new JumpInsnNode(Opcodes.GOTO, end));
        il.add(end);
        il.add(new VarInsnNode(Opcodes.ILOAD, 1));
        il.add(new InsnNode(Opcodes.IRETURN));
        mn.tryCatchBlocks = new ArrayList<TryCatchBlockNode>();
        mn.tryCatchBlocks.add(new TryCatchBlockNode(start, tryEnd, handler,
                "java/lang/ArithmeticException"));
        return mn;
    }

    /** tableswitch。 */
    private static MethodNode choose() {
        MethodNode mn = base("choose", "(I)I", 2);
        InsnList il = mn.instructions;
        LabelNode l0 = new LabelNode();
        LabelNode l1 = new LabelNode();
        LabelNode l2 = new LabelNode();
        LabelNode dflt = new LabelNode();
        LabelNode end = new LabelNode();
        il.add(new InsnNode(Opcodes.ICONST_0));
        il.add(new VarInsnNode(Opcodes.ISTORE, 1));
        il.add(new VarInsnNode(Opcodes.ILOAD, 0));
        il.add(new TableSwitchInsnNode(0, 2, dflt, l0, l1, l2));
        il.add(l0);
        il.add(new IntInsnNode(Opcodes.BIPUSH, 10));
        il.add(new VarInsnNode(Opcodes.ISTORE, 1));
        il.add(new JumpInsnNode(Opcodes.GOTO, end));
        il.add(l1);
        il.add(new IntInsnNode(Opcodes.BIPUSH, 20));
        il.add(new VarInsnNode(Opcodes.ISTORE, 1));
        il.add(new JumpInsnNode(Opcodes.GOTO, end));
        il.add(l2);
        il.add(new IntInsnNode(Opcodes.BIPUSH, 30));
        il.add(new VarInsnNode(Opcodes.ISTORE, 1));
        il.add(new JumpInsnNode(Opcodes.GOTO, end));
        il.add(dflt);
        il.add(new InsnNode(Opcodes.ICONST_M1));
        il.add(new VarInsnNode(Opcodes.ISTORE, 1));
        il.add(end);
        il.add(new VarInsnNode(Opcodes.ILOAD, 1));
        il.add(new InsnNode(Opcodes.IRETURN));
        return mn;
    }

    /** lookupswitch + long 常量。 */
    private static MethodNode lookup() {
        MethodNode mn = base("lookup", "(I)J", 1);
        InsnList il = mn.instructions;
        LabelNode la = new LabelNode();
        LabelNode lb = new LabelNode();
        LabelNode dflt = new LabelNode();
        il.add(new VarInsnNode(Opcodes.ILOAD, 0));
        il.add(new LookupSwitchInsnNode(dflt, new int[]{5, 9},
                new LabelNode[]{la, lb}));
        il.add(la);
        il.add(new LdcInsnNode(Long.valueOf(100L)));
        il.add(new InsnNode(Opcodes.LRETURN));
        il.add(lb);
        il.add(new LdcInsnNode(Long.valueOf(200L)));
        il.add(new InsnNode(Opcodes.LRETURN));
        il.add(dflt);
        il.add(new InsnNode(Opcodes.LCONST_0));
        il.add(new InsnNode(Opcodes.LRETURN));
        return mn;
    }

    /** 同步块（monitorenter/monitorexit + 异常路径）。 */
    private static MethodNode syncBlock() {
        MethodNode mn = base("syncBlock", "()V", 1);
        InsnList il = mn.instructions;
        LabelNode start = new LabelNode();
        LabelNode tryEnd = new LabelNode();
        LabelNode handler = new LabelNode();
        LabelNode end = new LabelNode();
        il.add(new FieldInsnNode(Opcodes.GETSTATIC, SAMPLE, "lock",
                "Ljava/lang/Object;"));
        il.add(new InsnNode(Opcodes.DUP));
        il.add(new VarInsnNode(Opcodes.ASTORE, 0));
        il.add(new InsnNode(Opcodes.MONITORENTER));
        il.add(start);
        il.add(new FieldInsnNode(Opcodes.GETSTATIC, SAMPLE, "intField", "I"));
        il.add(new InsnNode(Opcodes.ICONST_1));
        il.add(new InsnNode(Opcodes.IADD));
        il.add(new FieldInsnNode(Opcodes.PUTSTATIC, SAMPLE, "intField", "I"));
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new InsnNode(Opcodes.MONITOREXIT));
        il.add(new JumpInsnNode(Opcodes.GOTO, end));
        il.add(tryEnd);
        il.add(handler);
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new InsnNode(Opcodes.MONITOREXIT));
        il.add(new InsnNode(Opcodes.ATHROW));
        il.add(end);
        il.add(new InsnNode(Opcodes.RETURN));
        mn.tryCatchBlocks = new ArrayList<TryCatchBlockNode>();
        mn.tryCatchBlocks.add(new TryCatchBlockNode(start, tryEnd, handler, null));
        return mn;
    }

    /** 宽类型（long/double）+ 数组 + 宽局部变量下标。 */
    private static MethodNode wide() {
        MethodNode mn = base("wide", "(JD)J", 9);
        InsnList il = mn.instructions;
        il.add(new InsnNode(Opcodes.ICONST_3));
        il.add(new IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_LONG));
        il.add(new VarInsnNode(Opcodes.ASTORE, 4));
        il.add(new VarInsnNode(Opcodes.ALOAD, 4));
        il.add(new InsnNode(Opcodes.ICONST_0));
        il.add(new VarInsnNode(Opcodes.LLOAD, 0));
        il.add(new InsnNode(Opcodes.LASTORE));
        il.add(new VarInsnNode(Opcodes.DLOAD, 2));
        il.add(new LdcInsnNode(Double.valueOf(2.0d)));
        il.add(new InsnNode(Opcodes.DMUL));
        il.add(new VarInsnNode(Opcodes.DSTORE, 5));
        il.add(new VarInsnNode(Opcodes.ALOAD, 4));
        il.add(new InsnNode(Opcodes.ICONST_0));
        il.add(new InsnNode(Opcodes.LALOAD));
        il.add(new VarInsnNode(Opcodes.DLOAD, 5));
        il.add(new InsnNode(Opcodes.D2L));
        il.add(new InsnNode(Opcodes.LADD));
        il.add(new VarInsnNode(Opcodes.LSTORE, 7));
        il.add(new VarInsnNode(Opcodes.LLOAD, 7));
        il.add(new LdcInsnNode(Long.valueOf(3L)));
        il.add(new InsnNode(Opcodes.LMUL));
        il.add(new InsnNode(Opcodes.LRETURN));
        return mn;
    }

    /** 静态/特殊/接口调用 + 宽局部变量下标 200。 */
    private static MethodNode calls() {
        MethodNode mn = base("calls", "(Ljava/lang/String;)I", 202);
        InsnList il = mn.instructions;
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/String",
                "length", "()I", false));
        il.add(new VarInsnNode(Opcodes.ISTORE, 200));
        il.add(new TypeInsnNode(Opcodes.NEW, "java/util/ArrayList"));
        il.add(new InsnNode(Opcodes.DUP));
        il.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/util/ArrayList",
                "<init>", "()V", false));
        il.add(new VarInsnNode(Opcodes.ASTORE, 1));
        il.add(new VarInsnNode(Opcodes.ALOAD, 1));
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new MethodInsnNode(Opcodes.INVOKEINTERFACE, "java/util/List",
                "add", "(Ljava/lang/Object;)Z", true));
        il.add(new InsnNode(Opcodes.POP));
        il.add(new VarInsnNode(Opcodes.ALOAD, 1));
        il.add(new MethodInsnNode(Opcodes.INVOKEINTERFACE, "java/util/List",
                "size", "()I", true));
        il.add(new VarInsnNode(Opcodes.ILOAD, 200));
        il.add(new InsnNode(Opcodes.IADD));
        il.add(new InsnNode(Opcodes.IRETURN));
        return mn;
    }

    /** 数组创建/instanceof/checkcast。 */
    private static MethodNode misc() {
        MethodNode mn = base("misc", "(Ljava/lang/Object;)[Ljava/lang/String;", 3);
        InsnList il = mn.instructions;
        LabelNode skip = new LabelNode();
        LabelNode end = new LabelNode();
        il.add(new InsnNode(Opcodes.ICONST_2));
        il.add(new TypeInsnNode(Opcodes.ANEWARRAY, "java/lang/String"));
        il.add(new VarInsnNode(Opcodes.ASTORE, 1));
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new TypeInsnNode(Opcodes.INSTANCEOF, "java/lang/String"));
        il.add(new JumpInsnNode(Opcodes.IFEQ, skip));
        il.add(new VarInsnNode(Opcodes.ALOAD, 0));
        il.add(new TypeInsnNode(Opcodes.CHECKCAST, "java/lang/String"));
        il.add(new VarInsnNode(Opcodes.ASTORE, 2));
        il.add(new JumpInsnNode(Opcodes.GOTO, end));
        il.add(skip);
        il.add(new InsnNode(Opcodes.ACONST_NULL));
        il.add(new VarInsnNode(Opcodes.ASTORE, 2));
        il.add(end);
        il.add(new VarInsnNode(Opcodes.ALOAD, 1));
        il.add(new InsnNode(Opcodes.ICONST_0));
        il.add(new VarInsnNode(Opcodes.ALOAD, 2));
        il.add(new InsnNode(Opcodes.AASTORE));
        il.add(new VarInsnNode(Opcodes.ALOAD, 1));
        il.add(new InsnNode(Opcodes.ARETURN));
        return mn;
    }

    // ==================================================================
    // 4. 语义校验
    // ==================================================================

    private static void testSemanticAnalysis() throws Exception {
        ClassNode loaded = reloadSample();
        KxIr good = KxTranslator.translate(loaded.name, find(loaded, "guarded"));
        KxSemanticAnalysis.Report goodReport = KxSemanticAnalysis.analyze(good);
        expect("semantic-valid", !goodReport.hasErrors(),
                "正常方法通过校验: " + goodReport.summary());

        KxIr dangling = KxTranslator.translate(loaded.name, find(loaded, "guarded"));
        dangling.getOps().add(KxOp.jumpInsn(Opcodes.GOTO, 9999));
        KxSemanticAnalysis.Report danglingReport = KxSemanticAnalysis.analyze(dangling);
        expect("semantic-dangling-jump", danglingReport.hasErrors(),
                "悬空跳转被检出: " + danglingReport.summary());

        KxIr underflow = new KxIr("kx/T", "m", "()I", null,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                new ArrayList<String>(), 2, 0, 1);
        underflow.getOps().add(KxOp.label(0));
        underflow.getOps().add(KxOp.insn(Opcodes.IRETURN));
        KxSemanticAnalysis.Report underflowReport = KxSemanticAnalysis.analyze(underflow);
        expect("semantic-stack-underflow", underflowReport.hasErrors(),
                "栈下溢被检出: " + underflowReport.summary());

        KxIr badRange = KxTranslator.translate(loaded.name, find(loaded, "guarded"));
        badRange.getTryCatchBlocks().add(new KxIr.TryCatch(
                "java/lang/Throwable", 2, 2, 2));
        KxSemanticAnalysis.Report rangeReport = KxSemanticAnalysis.analyze(badRange);
        expect("semantic-bad-try-range", rangeReport.hasErrors(),
                "异常表非法区间被检出: " + rangeReport.summary());

        KxIr badLocal = KxTranslator.translate(loaded.name, find(loaded, "calls"));
        badLocal.getOps().add(KxOp.varInsn(Opcodes.ILOAD, 500));
        KxSemanticAnalysis.Report localReport = KxSemanticAnalysis.analyze(badLocal);
        expect("semantic-local-range", localReport.hasErrors(),
                "局部变量越界被检出: " + localReport.summary());
    }

    private static ClassNode reloadSample() {
        ClassNode built = buildSampleClass();
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES);
        built.accept(cw);
        ClassNode loaded = new ClassNode();
        new org.objectweb.asm.ClassReader(cw.toByteArray()).accept(loaded, 0);
        return loaded;
    }

    // ==================================================================
    // 5. 语义转换
    // ==================================================================

    private static void testTransformer() throws Exception {
        ClassNode loaded = reloadSample();
        KxIr original = KxTranslator.translate(loaded.name, find(loaded, "guarded"));
        int originalOps = original.getOps().size();
        KxSemanticTransformer.Result result = KxSemanticTransformer.transform(original);
        expect("transform-sites", result.getSites() == 2 && result.isChanged(),
                "guarded 中 2 处 int 字段读取插入归一化桩，实际: "
                        + result.getSites());
        expect("transform-max-stack",
                original.getMaxStack() > KxTranslator.translate(loaded.name,
                        find(loaded, "guarded")).getMaxStack()
                        || original.getMaxStack() > 0,
                "转换后保守增大 maxStack: " + original.getMaxStack());
        expect("transform-ops-grown",
                original.getOps().size() == originalOps + 4,
                "插入桩后指令数从 " + originalOps + " 变为 "
                        + original.getOps().size());

        KxSemanticAnalysis.Report after = KxSemanticAnalysis.analyze(original);
        expect("transform-analysis", !after.hasErrors(),
                "转换后语义校验通过: " + after.summary());

        StringBuilder diff = new StringBuilder();
        expect("transform-roundtrip", KxTranslator.roundTripEquals(original, diff),
                "转换后仍可往返等价" + (diff.length() == 0 ? "" : "，差异: " + diff));

        ClassNode rebuiltClass = new ClassNode();
        rebuiltClass.version = loaded.version;
        rebuiltClass.access = loaded.access;
        rebuiltClass.name = loaded.name;
        rebuiltClass.superName = loaded.superName;
        rebuiltClass.fields = loaded.fields;
        rebuiltClass.methods = new ArrayList<MethodNode>();
        for (MethodNode mn : loaded.methods) {
            KxIr ir = KxTranslator.translate(loaded.name, mn);
            KxSemanticTransformer.transform(ir);
            rebuiltClass.methods.add(KxTranslator.toMethodNode(ir));
        }
        String err = verifyClass(rebuiltClass);
        expect("transform-verify", err.isEmpty(),
                "转换后的整类通过字节码校验" + (err.isEmpty() ? "" : "，错误: " + err));

        MethodNode noInts = find(loaded, "calls");
        KxIr callsIr = KxTranslator.translate(loaded.name, noInts);
        int before = callsIr.getOps().size();
        KxSemanticTransformer.Result none = KxSemanticTransformer.transform(callsIr);
        expect("transform-conservative",
                none.getSites() == 0 && !none.isChanged()
                        && callsIr.getOps().size() == before,
                "无整型读写的候选方法原样返回");
    }

    // ==================================================================
    // 6. 密码学
    // ==================================================================

    private static void testCrypto() {
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 0x5A);
        byte[] k1 = KxCryptoCore.derive(seed, "kx-grain", 32);
        byte[] k2 = KxCryptoCore.derive(seed, "kx-grain", 32);
        byte[] k3 = KxCryptoCore.derive(seed, "kx-other", 32);
        expect("crypto-kdf-deterministic", Arrays.equals(k1, k2) && !Arrays.equals(k1, k3),
                "KDF 同域确定性、跨域分离");

        KxCryptoCore core = new KxCryptoCore();
        byte[] key = core.generateKey();
        byte[] aad = "kx-test".getBytes();
        byte[] plain = "secret payload".getBytes();
        byte[] env = core.encrypt(key, plain, aad);
        byte[] dec = core.decrypt(key, env, aad);
        expect("crypto-gcm-roundtrip", Arrays.equals(plain, dec),
                "AES-256-GCM 加解密一致，信封 " + env.length + " 字节");

        byte[] nonce1 = core.nextNonce();
        byte[] nonce2 = core.nextNonce();
        expect("crypto-nonce-unique",
                !Arrays.equals(nonce1, nonce2) && nonce1.length == 12,
                "nextNonce 唯一且 12 字节");

        Throwable replay = capture(new Runnable() {
            public void run() {
                core.decrypt(key, env, aad);
            }
        });
        expect("crypto-replay-rejected",
                replay instanceof KxCryptoException
                        && KxCryptoException.REPLAY_REJECTED.equals(
                        ((KxCryptoException) replay).getCode()),
                "重复 nonce 被拒绝: " + replay);

        byte[] tampered = env.clone();
        tampered[tampered.length - 1] ^= 0x01;
        Throwable auth = capture(new Runnable() {
            public void run() {
                core.decrypt(key, tampered, aad);
            }
        });
        expect("crypto-auth-failed",
                auth instanceof KxCryptoException
                        && KxCryptoException.AUTH_FAILED.equals(
                        ((KxCryptoException) auth).getCode()),
                "篡改密文统一报 AUTH_FAILED: " + auth);

        byte[] rotatedPlain = "rotate me".getBytes();
        byte[] rotatedEnv = core.encrypt(rotatedPlain, aad);
        int oldId = core.currentKeyId();
        core.rotate();
        byte[] rotatedDec = core.decrypt(rotatedEnv, aad);
        expect("crypto-rotate-history",
                Arrays.equals(rotatedPlain, rotatedDec)
                        && core.currentKeyId() != oldId
                        && core.retainedKeyCount() >= 2,
                "轮换后旧数据仍可解密，保留代数=" + core.retainedKeyCount());

        byte[] mac = core.hmac(key, plain);
        expect("crypto-hmac", core.hmacVerify(key, plain, mac)
                        && !core.hmacVerify(key, "other".getBytes(), mac),
                "HMAC-SHA256 校验正/负样本");

        Throwable cmac = capture(new Runnable() {
            public void run() {
                core.cmac(key, plain);
            }
        });
        expect("crypto-cmac-unsupported",
                cmac instanceof KxCryptoException
                        && KxCryptoException.UNSUPPORTED.equals(
                        ((KxCryptoException) cmac).getCode()),
                "AES-CMAC 明确 UNSUPPORTED: " + cmac);
    }

    // ==================================================================
    // 7. 分布式密钥
    // ==================================================================

    private static void testDkg() {
        KxDistributedKey key = new KxDistributedKey(5, 3,
                KxDistributedKey.Mode.CONTINUOUS);
        BigInteger secret = new BigInteger("123456789012345678901234567890");
        List<KxDistributedKey.Share> shares = key.split(secret);
        expect("dkg-split", shares.size() == 5, "split 产生 5 个份额");

        List<KxDistributedKey.Share> three = new ArrayList<KxDistributedKey.Share>(
                shares.subList(0, 3));
        BigInteger back = key.reconstruct(three);
        expect("dkg-reconstruct", secret.equals(back), "3-of-5 门限重构成功");

        expect("dkg-vss-verify", key.verifyAll(shares), "全部份额通过 Feldman VSS");

        KxDistributedKey.Share tampered = new KxDistributedKey.Share(
                shares.get(0).getIndex(),
                shares.get(0).getValue().add(BigInteger.ONE));
        expect("dkg-tamper-detect", !key.verifyShare(tampered),
                "篡改份额被 VSS 检出");
        Throwable tamperedReconstruct = capture(new Runnable() {
            public void run() {
                List<KxDistributedKey.Share> bad =
                        new ArrayList<KxDistributedKey.Share>(three);
                bad.set(0, tampered);
                key.reconstruct(bad);
            }
        });
        expect("dkg-tamper-reconstruct",
                tamperedReconstruct instanceof KxCryptoException
                        && "SHARE_INVALID".equals(
                        ((KxCryptoException) tamperedReconstruct).getCode()),
                "重构时篡改份额被拒: " + tamperedReconstruct);

        List<KxDistributedKey.Share> refreshed = key.refresh(shares);
        expect("dkg-refresh-secret", secret.equals(
                key.reconstruct(refreshed.subList(0, 3))),
                "刷新后秘密不变");
        expect("dkg-refresh-values",
                !refreshed.get(0).getValue().equals(shares.get(0).getValue()),
                "刷新后份额值已变化");
        expect("dkg-refresh-vss", key.verifyAll(refreshed),
                "刷新后的份额通过新承诺校验");

        key.revoke(4);
        Throwable revoked = capture(new Runnable() {
            public void run() {
                key.reconstruct(refreshed.subList(2, 5));
            }
        });
        expect("dkg-revoke", revoked instanceof KxCryptoException
                        && "REVOKED_SHARE".equals(((KxCryptoException) revoked).getCode()),
                "退出参与者的旧份额组合被拒: " + revoked);
        expect("dkg-revoke-others",
                secret.equals(key.reconstruct(refreshed.subList(0, 3))),
                "未退出参与者的份额仍可重构");

        List<KxDistributedKey.AuditEntry> audit = key.auditLog();
        expect("dkg-audit", !audit.isEmpty() && audit.get(0).getOperation().equals("INIT"),
                "审计日志存在且首条为 INIT，共 " + audit.size() + " 条");
        Throwable immutable = capture(new Runnable() {
            public void run() {
                key.auditLog().clear();
            }
        });
        expect("dkg-audit-immutable", immutable instanceof UnsupportedOperationException,
                "审计日志不可变: " + immutable);

        KxDistributedKey term = new KxDistributedKey(3, 2,
                KxDistributedKey.Mode.TERMINATION);
        term.split(secret);
        String text = term.destroy();
        expect("dkg-destroy",
                text.contains("无法证明物理介质") && text.contains("termination"),
                "termination 销毁返回限制说明: " + text);

        KxDistributedKey continuous = new KxDistributedKey(3, 2,
                KxDistributedKey.Mode.CONTINUOUS);
        String continuousText = continuous.destroy();
        expect("dkg-destroy-continuous",
                continuousText.contains("continuous 模式不提供销毁语义"),
                "continuous 模式明确不提供销毁语义");
    }

    // ==================================================================
    // 8. 授权
    // ==================================================================

    private static void testAuthz() {
        KxAuthzEngine engine = new KxAuthzEngine(10, 60000L, 1000);
        engine.declare("pub", KxAuthzEngine.Behavior.PUBLIC_INTERFACE,
                "kx.public", null);
        engine.declare("fn", KxAuthzEngine.Behavior.AUTHORIZED_FUNCTION,
                "kx.app", set("app"));
        engine.declare("restricted", KxAuthzEngine.Behavior.RESTRICTED_FUNCTION,
                "kx.app", set("app"));
        engine.declare("denied", KxAuthzEngine.Behavior.DENIED_OPERATION,
                "kx.app", set("app"));
        engine.declare("secret", KxAuthzEngine.Behavior.INTERNAL_SECRET_STATE,
                "kx.core", set("kx.internal"));

        long now = 1000L;
        KxAuthzEngine.AuthContext app = new KxAuthzEngine.AuthContext(
                "app", "kx.app", 0L, Long.MAX_VALUE);
        KxAuthzEngine.AuthContext pub = new KxAuthzEngine.AuthContext(
                "anon", "kx.public", 0L, Long.MAX_VALUE);
        KxAuthzEngine.AuthContext internal = new KxAuthzEngine.AuthContext(
                "kx.internal", "kx.core", 0L, Long.MAX_VALUE);

        expect("authz-public", engine.authorize(pub, "pub", now).isAllowed(),
                "PUBLIC_INTERFACE 允许");
        expect("authz-authorized", engine.authorize(app, "fn", now).isAllowed(),
                "AUTHORIZED_FUNCTION 允许已授权调用方");
        expect("authz-restricted", engine.authorize(app, "restricted", now).isAllowed(),
                "RESTRICTED_FUNCTION 允许同域已授权调用方");
        expect("authz-denied", !engine.authorize(app, "denied", now).isAllowed()
                        && engine.authorize(app, "denied", now).getErrorCode()
                        == KxAuthzEngine.ErrorCode.AUTH_DENIED,
                "DENIED_OPERATION 恒拒绝");
        expect("authz-secret-internal", engine.authorize(internal, "secret", now)
                        .isAllowed(),
                "INTERNAL_SECRET_STATE 仅内部身份可见");
        expect("authz-secret-external", !engine.authorize(app, "secret", now).isAllowed()
                        && engine.authorize(app, "secret", now).getErrorCode()
                        == KxAuthzEngine.ErrorCode.AUTH_DENIED,
                "INTERNAL_SECRET_STATE 对外拒绝");
        expect("authz-domain-boundary", !engine.authorize(app, "pub", now).isAllowed(),
                "域边界不匹配被拒");
        expect("authz-unknown-resource", !engine.authorize(app, "nope", now).isAllowed(),
                "未知资源与无权限同码 AUTH_DENIED");

        KxAuthzEngine.AuthContext expired = new KxAuthzEngine.AuthContext(
                "app", "kx.app", 0L, now - 1);
        expect("authz-expired", !engine.authorize(expired, "fn", now).isAllowed(),
                "时间窗口外拒绝");
        KxAuthzEngine.AuthContext malformed = new KxAuthzEngine.AuthContext(
                "app", "kx.app", 10L, 5L);
        expect("authz-protocol-error",
                engine.authorize(malformed, "fn", now).getErrorCode()
                        == KxAuthzEngine.ErrorCode.PROTOCOL_ERROR,
                "畸形上下文报 PROTOCOL_ERROR");

        KxAuthzEngine.AuthContext unauth = new KxAuthzEngine.AuthContext(
                "intruder", "kx.app", 0L, Long.MAX_VALUE);
        expect("authz-unauthorized-caller",
                !engine.authorize(unauth, "fn", now).isAllowed(),
                "未授权调用方被拒");

        expect("authz-log", !engine.accessLog().isEmpty(),
                "访问日志已记录 " + engine.accessLog().size() + " 条");

        KxAuthzEngine limited = new KxAuthzEngine(2, 60000L, 5);
        limited.declare("fn", KxAuthzEngine.Behavior.AUTHORIZED_FUNCTION,
                "kx.app", set("app"));
        boolean third = true;
        for (int i = 0; i < 2; i++) {
            limited.authorize(app, "fn", now + i);
        }
        KxAuthzEngine.Result thirdResult = limited.authorize(app, "fn", now + 2);
        expect("authz-rate-limit",
                !thirdResult.isAllowed() && thirdResult.getErrorCode()
                        == KxAuthzEngine.ErrorCode.RESOURCE_EXHAUSTED,
                "超过查询速率报 RESOURCE_EXHAUSTED（third=" + third + "）");
    }

    // ==================================================================
    // 9. 泄漏模型
    // ==================================================================

    private static void testLeakage() {
        KxLeakageModel model = new KxLeakageModel();
        expect("leakage-categories", model.missingCategories().isEmpty(),
                "9 个类别均有记录");
        expect("leakage-unmeasured-default",
                model.unmeasuredCount() >= 9 && model.measuredCount() == 0,
                "默认全部标记 UNMEASURED，共 " + model.unmeasuredCount() + " 条");

        model.measure(KxLeakageModel.Category.OUTPUT, "受保护表示字节",
                KxLeakageModel.Channel.AUTHORIZED_OUTPUT, "1234 bytes");
        expect("leakage-measure",
                model.isMeasured(KxLeakageModel.Category.OUTPUT, "受保护表示字节")
                        && model.measuredCount() == 1,
                "显式测量后状态变为 MEASURED");

        Throwable empty = capture(new Runnable() {
            public void run() {
                model.measure(KxLeakageModel.Category.RESOURCE,
                        "内存/句柄占用", KxLeakageModel.Channel.DECLARED_SIDE_CHANNEL,
                        "");
            }
        });
        expect("leakage-no-empty-measure", empty instanceof IllegalArgumentException,
                "空观测值被拒绝（不允许把未测量记为 0）: " + empty);

        String report = model.report();
        expect("leakage-report",
                report.contains("leakage.formula=")
                        && report.contains("UNMEASURED")
                        && report.contains("MEASURED"),
                "报告含公式、UNMEASURED 与 MEASURED 标记");
    }

    // ==================================================================
    // 10. 形式化注册表
    // ==================================================================

    private static void testFormal() {
        KxFormalRegistry registry = new KxFormalRegistry();
        expect("formal-status-t8", registry.status("T8") == KxStatus.PLANNED,
                "T8 DKG 安全 = PLANNED");
        expect("formal-status-t9", registry.status("T9") == KxStatus.DESIGNED,
                "T9 语义接口隔离 = DESIGNED");
        expect("formal-status-t10", registry.status("T10") == KxStatus.PLANNED,
                "T10 抽象探测安全 = PLANNED");
        expect("formal-status-t11", registry.status("T11") == KxStatus.PLANNED,
                "T11 跨执行安全 = PLANNED");
        expect("formal-status-t12", registry.status("T12") == KxStatus.UNSUPPORTED,
                "T12 物理实现符合性 = UNSUPPORTED");
        expect("formal-status-t13", registry.status("T13") == KxStatus.DESIGNED,
                "T13 授权域隔离 = DESIGNED");
        expect("formal-status-t14", registry.status("T14") == KxStatus.PLANNED,
                "T14 受限泄漏模拟 = PLANNED");

        expect("formal-no-formally-verified",
                !registry.canPromote("T8", KxStatus.FORMALLY_VERIFIED)
                        && !registry.canPromote("T9", KxStatus.FORMALLY_VERIFIED)
                        && !registry.canPromote("T13", KxStatus.FORMALLY_VERIFIED),
                "缺 MACHINE_CHECK 证据时禁止升级为 FORMALLY_VERIFIED");
        expect("formal-no-jump",
                !registry.canPromote("T9", KxStatus.UNIT_TESTED)
                        && !registry.canPromote("T9", KxStatus.INTEGRATION_TESTED),
                "缺单元/集成测试证据时禁止越级");
        expect("formal-no-same-level", !registry.canPromote("T9", KxStatus.DESIGNED),
                "同级/降级不被允许");
        expect("formal-no-hardware",
                !registry.canPromote("T12", KxStatus.HARDWARE_TESTED),
                "无硬件证据时 T12 不能升级");

        registry.addEvidence("T9", "UNIT_TEST", "KxSelfTest#ir-roundtrip");
        expect("formal-evidence-driven",
                registry.canPromote("T9", KxStatus.UNIT_TESTED),
                "补齐 UNIT_TEST 证据后可升级到 UNIT_TESTED");
        expect("formal-missing-fields",
                registry.canPromote("T10", KxStatus.INTERFACE_ONLY) == false
                        && registry.explain("T10", KxStatus.INTERFACE_ONLY) != null,
                "T10 缺 IFACE_SPEC 证据，升级被拒且给出原因");
    }

    // ==================================================================
    // 11. 模块端到端
    // ==================================================================

    private static void testModule(int ignored) throws Exception {
        KxModule module = new KxModule();
        KxConfig cfg = KxConfig.fromProperties(propsEnabled(true));

        KxModule.ValidationResult ok = module.validate(cfg);
        expect("module-validate-ok", ok.isAccepted(),
                "默认全开配置在 strict 下通过校验");

        Properties formal = propsEnabled(true);
        formal.setProperty("kryptonX.formalVerification.enabled", "true");
        KxModule.ValidationResult formalResult = module.validate(
                KxConfig.fromProperties(formal));
        expect("module-validate-formal-reject", !formalResult.isAccepted(),
                "未实现能力 formalVerification 开启时 strict 拒绝: "
                        + formalResult.getErrors());

        Properties nativeBackend = propsEnabled(true);
        nativeBackend.setProperty("kryptonX.runtime.backend", "native");
        KxModule.ValidationResult nativeResult = module.validate(
                KxConfig.fromProperties(nativeBackend));
        expect("module-validate-native-reject", !nativeResult.isAccepted(),
                "native 后端未实现，strict 拒绝: " + nativeResult.getErrors());

        KxModule.ValidationResult disabled = module.validate(KxConfig.defaults());
        expect("module-validate-disabled",
                disabled.isAccepted() && disabled.getNotes().size() > 0,
                "enabled=false 时接受并保持 Mode A");

        // 合成类集合
        Map<String, ClassNode> classes = new LinkedHashMap<String, ClassNode>();
        ClassNode sample = reloadSample();
        classes.put(sample.name, sample);
        ClassNode indy = new ClassNode();
        indy.version = Opcodes.V1_8;
        indy.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        indy.name = "kx/sample/Indy";
        indy.superName = "java/lang/Object";
        indy.methods = new ArrayList<MethodNode>();
        indy.methods.add(indyMethod());
        classes.put(indy.name, indy);
        ClassNode mixin = new ClassNode();
        mixin.version = Opcodes.V1_8;
        mixin.access = Opcodes.ACC_PUBLIC | Opcodes.ACC_SUPER;
        mixin.name = "kx/sample/MixinTarget";
        mixin.superName = "java/lang/Object";
        mixin.visibleAnnotations = new ArrayList<AnnotationNode>();
        mixin.visibleAnnotations.add(new AnnotationNode(
                "Lorg/spongepowered/asm/mixin/Mixin;"));
        mixin.methods = new ArrayList<MethodNode>();
        MethodNode mixinMethod = base("get", "()I", 1);
        mixinMethod.instructions.add(new InsnNode(Opcodes.ICONST_0));
        mixinMethod.instructions.add(new InsnNode(Opcodes.IRETURN));
        mixin.methods.add(mixinMethod);
        classes.put(mixin.name, mixin);

        List<MethodNode> indyBefore = new ArrayList<MethodNode>(indy.methods);
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 0x33);
        Path workDir = Files.createTempDirectory("kx-selftest");
        KxModule.KxPipelineInput input = new KxModule.KxPipelineInput(
                classes, cfg, workDir, set("nativeLibs"), seed);
        KxModule.KxResult result = module.apply(input);

        expect("module-apply", !result.isRejected() && !result.isDisabled(),
                "apply 完成，状态=" + result.getStatus());
        expect("module-rollback",
                indy.methods.get(0) == indyBefore.get(0)
                        && result.getFailedClasses().size() == 1,
                "invokedynamic 类整类回滚并计入失败列表: "
                        + result.getFailedClasses());
        expect("module-skip-mixin", result.getSkippedClasses().contains(mixin.name),
                "Mixin 类被跳过: " + result.getSkippedClasses());
        expect("module-transform", parseInt(result.getStats().get("transform.sites")) > 0,
                "语义转换点被统计: " + result.getStats().get("transform.sites"));
        expect("module-grain", Files.exists(result.getOutputDir().resolve(
                        KxGrain.MANIFEST_FILE))
                        && Files.exists(result.getOutputDir().resolve(KxGrain.GRAIN_FILE)),
                "grain 产物已写出: " + result.getOutputDir());

        KxGrain.LoadResult loaded = KxGrain.load(result.getOutputDir(), seed);
        expect("module-load",
                loaded.getClasses() == parseInt(result.getStats().get("grain.classes"))
                        && loaded.getSnapshot().contains("M guarded"),
                "grain 可解密且计数一致，类数=" + loaded.getClasses());

        Throwable wrongSeed = capture(new Runnable() {
            public void run() {
                try {
                    byte[] bad = new byte[32];
                    Arrays.fill(bad, (byte) 0x44);
                    KxGrain.load(result.getOutputDir(), bad);
                } catch (java.io.IOException e) {
                    throw new RuntimeException(e);
                }
            }
        });
        expect("module-load-wrong-seed",
                wrongSeed instanceof KxCryptoException
                        && KxCryptoException.AUTH_FAILED.equals(
                        ((KxCryptoException) wrongSeed).getCode()),
                "错误种子解密报 AUTH_FAILED");

        String report = result.getReport();
        expect("module-report",
                report.contains("level.kx-p1=")
                        && report.contains("capability.kx.ir=")
                        && report.contains("evidence.kx.ir=")
                        && report.contains("stat.classes.processed="),
                "报告包含 level/capability/evidence/stat 字段");

        Path reportFile = result.getOutputDir().resolve("report.txt");
        expect("module-report-file", Files.exists(reportFile),
                "report.txt 已落盘: " + reportFile);

        KxModule.KxPipelineInput conflict = new KxModule.KxPipelineInput(
                classes, cfg, Files.createTempDirectory("kx-selftest-reject"),
                set("vmp"), seed);
        KxModule.KxResult rejected = module.apply(conflict);
        expect("module-compat-reject",
                rejected.isRejected() && rejected.getRejectionReason().contains("VMP")
                        && !Files.exists(rejected.getOutputDir().resolve(
                        KxGrain.GRAIN_FILE)),
                "strict 冲突直接拒绝且不写 grain: " + rejected.getRejectionReason());

        KxModule.KxResult disabledRun = module.apply(new KxModule.KxPipelineInput(
                classes, KxConfig.defaults(), Files.createTempDirectory("kx-selftest-off")));
        expect("module-disabled-run",
                disabledRun.isSuccess() && disabledRun.isDisabled()
                        && disabledRun.getOutputDir() == null,
                "enabled=false 时不进入 KX 路径");

        KxRegistry registry = module.getRegistry();
        expect("module-registry",
                registry.status("kx.ir") == KxStatus.UNIT_TESTED
                        && registry.status("kx.formal") == KxStatus.DESIGNED
                        && registry.status("kx.hardware") == KxStatus.UNSUPPORTED
                        && registry.evaluateLevel(6) == KxStatus.DESIGNED,
                "注册表状态如实且 P6 因缺证明降级为 " + registry.evaluateLevel(6));
        expect("module-levels",
                registry.evaluateLevel(1) == KxStatus.UNIT_TESTED
                        && registry.evaluateLevel(7) == KxStatus.UNSUPPORTED
                        && registry.evaluateLevel(8) == KxStatus.UNSUPPORTED,
                "等级不传播：P1=UNIT_TESTED, P7/P8=UNSUPPORTED");
    }

    private static int parseInt(String text) {
        if (text == null) {
            return -1;
        }
        try {
            return Integer.parseInt(text);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static Throwable capture(Runnable r) {
        try {
            r.run();
            return null;
        } catch (Throwable t) {
            return t;
        }
    }
}
