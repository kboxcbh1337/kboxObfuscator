package com.kbox.agent;

import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.security.ProtectionDomain;

/**
 * 通用 Agent 引导器（Java 8–27 同一套产物）。
 *
 * <p>通过 {@code -javaagent:app.jar}（或 {@code -Dkbox.aeg.file} + agentmain）
 * 安装一个 {@link ClassFileTransformer}：类加载时若容器中存在整类记录，就用
 * 解密并按 HMAC 验证过的原始字节替换发布包里的存根类。
 *
 * <p>为什么只覆写 6 参 {@code transform}：JDK 9+ 的 7 参重载提供了默认实现，
 * 会委托到 6 参版本，因此同一份字节码在 8–27 上都能工作，且不触碰任何 JDK
 * 内部 API。
 *
 * <p>Fail-closed：容器存在但解析/认证失败时直接抛错终止启动，绝不静默使用
 * 存根运行（存根会在首次调用时抛 NPE，属于误导性故障）。
 */
public final class KboxAegAgent {

    private KboxAegAgent() {
    }

    public static void premain(String args, Instrumentation inst) {
        install(args, inst);
    }

    public static void agentmain(String args, Instrumentation inst) {
        install(args, inst);
    }

    private static void install(String args, Instrumentation inst) {
        AegContainerReader c;
        try {
            c = AegContainerReader.load(KboxAegAgent.class);
        } catch (Throwable t) {
            throw new IllegalStateException("KBox AEG container rejected: " + t.getMessage(), t);
        }
        if (c == null) {
            if (Boolean.getBoolean("kbox.aeg.verbose")) {
                System.err.println("[KBox AEG] no container (kbox.aeg.file / "
                        + AegContainerReader.RESOURCE + "); agent inactive");
            }
            return;
        }
        inst.addTransformer(new Transformer(c), false);
        if (Boolean.getBoolean("kbox.aeg.verbose")) {
            System.err.println("[KBox AEG] active: classes=" + c.classCount()
                    + " build=" + c.buildId());
        }
    }

    private static final class Transformer implements ClassFileTransformer {

        private final AegContainerReader container;

        Transformer(AegContainerReader container) {
            this.container = container;
        }

        @Override
        public byte[] transform(ClassLoader loader, String className,
                                Class<?> classBeingRedefined,
                                ProtectionDomain protectionDomain,
                                byte[] classfileBuffer) {
            if (className == null || classfileBuffer == null || classBeingRedefined != null) {
                return null;
            }
            // 不碰自身引导类（容器里也不会有它们的记录）。
            if (className.startsWith("com/kbox/agent/")) {
                return null;
            }
            byte[] plain = container.wholeClass(className);
            return plain == null ? null : plain;
        }
    }
}
