package com.kbox.agent;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/**
 * 内嵌启动器：{@code Main-Class} 被替换为本类时自动让 AEG 生效。
 *
 * <p>两条路径：
 * <ol>
 *   <li><b>普通可执行 jar</b>：进程内用 {@link AegClassLoader} 加载并调用原
 *       {@code main}，不产生子进程；</li>
 *   <li><b>嵌套 jar（Spring Boot / War 布局）</b>：以
 *       {@code -javaagent:自身jar} 重新拉起子进程（保留原有加载器语义），
 *       子进程内通过系统属性 {@code kbox.aeg.launcher.child=true} 直接委托原
 *       Main-Class。</li>
 * </ol>
 *
 * <p>原始入口类记录在清单属性 {@code Kbox-Original-Main-Class}。
 */
public final class AegLauncher {

    private AegLauncher() {
    }

    public static void main(String[] args) throws Exception {
        File self = locateSelfJar();
        String origMain = System.getProperty(AegContainerReader.PROP_MAIN);
        boolean child = Boolean.getBoolean("kbox.aeg.launcher.child");

        boolean nested = false;
        if (self != null) {
            JarFile jf = new JarFile(self);
            try {
                Manifest mf = jf.getManifest();
                if (mf != null) {
                    String v = mf.getMainAttributes().getValue("Kbox-Original-Main-Class");
                    if (v != null && v.trim().length() > 0) {
                        origMain = v.trim();
                    }
                }
                nested = isNestedJar(jf);
            } finally {
                jf.close();
            }
        }
        if (origMain == null || origMain.trim().length() == 0) {
            System.err.println("[KBox AEG] launcher: missing Kbox-Original-Main-Class");
            System.exit(2);
        }
        if (origMain.trim().startsWith("com.kbox.agent.")) {
            System.err.println("[KBox AEG] launcher recursion refused: " + origMain);
            System.exit(2);
        }

        if (!child && nested && self != null) {
            reexec(self, args);
            return;
        }

        if (child) {
            // 子进程：agent 已安装，直接按原语义加载入口类。
            invoke(origMain, args, null);
            return;
        }

        AegContainerReader container = null;
        try {
            container = AegContainerReader.load(AegLauncher.class);
        } catch (RuntimeException e) {
            System.err.println("[KBox AEG] " + e.getMessage());
        }
        List<URL> urls = new ArrayList<URL>();
        if (self != null) {
            urls.add(self.toURI().toURL());
        }
        String cp = System.getProperty("java.class.path", "");
        for (String part : cp.split(File.pathSeparator)) {
            if (part.length() == 0) {
                continue;
            }
            File f = new File(part);
            if (f.exists()) {
                urls.add(f.toURI().toURL());
            }
        }
        URLClassLoader cl = new AegClassLoader(urls.toArray(new URL[urls.size()]),
                container, ClassLoader.getSystemClassLoader().getParent());
        Thread.currentThread().setContextClassLoader(cl);
        invoke(origMain, args, cl);
    }

    private static void invoke(String mainClass, String[] args, ClassLoader loader)
            throws Exception {
        Class<?> k = loader == null
                ? Class.forName(mainClass)
                : Class.forName(mainClass, true, loader);
        Method m = k.getMethod("main", String[].class);
        m.invoke(null, (Object) args);
    }

    private static void reexec(File self, String[] args) throws Exception {
        String exe = new File(new File(System.getProperty("java.home"), "bin"),
                isWindows() ? "java.exe" : "java").getAbsolutePath();
        List<String> cmd = new ArrayList<String>();
        cmd.add(exe);
        cmd.add("-javaagent:" + self.getAbsolutePath());
        cmd.add("-Dkbox.aeg.launcher.child=true");
        cmd.add("-jar");
        cmd.add(self.getAbsolutePath());
        for (String a : args) {
            cmd.add(a);
        }
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.inheritIO();
        Process p = pb.start();
        System.exit(p.waitFor());
    }

    private static boolean isWindows() {
        return File.separatorChar == '\\';
    }

    private static boolean isNestedJar(JarFile jf) {
        Enumeration<JarEntry> en = jf.entries();
        while (en.hasMoreElements()) {
            String n = en.nextElement().getName();
            if (n.startsWith("BOOT-INF/") || n.startsWith("WEB-INF/lib/")
                    || n.startsWith("WEB-INF/classes/")) {
                return true;
            }
        }
        return false;
    }

    private static File locateSelfJar() {
        try {
            URL url = AegLauncher.class.getProtectionDomain().getCodeSource().getLocation();
            if (url == null || !"file".equalsIgnoreCase(url.getProtocol())) {
                return null;
            }
            File f = new File(url.toURI());
            return f.isFile() && f.getName().toLowerCase().endsWith(".jar") ? f : null;
        } catch (Throwable t) {
            return null;
        }
    }
}
