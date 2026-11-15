package com.kbox.agent;

import java.io.IOException;
import java.net.URL;
import java.net.URLClassLoader;

/**
 * 内嵌加载器：从被保护 jar 读取类字节，若容器内有整类记录则替换为解密后的
 * 原始字节后再 {@code defineClass}。
 *
 * <p>用于 {@link AegLauncher} 的无子进程启动路径（普通可执行 jar）。MC Mod
 * 等由宿主加载器加载的场景走 Agent 路线，不使用本类。
 */
final class AegClassLoader extends URLClassLoader {

    static {
        ClassLoader.registerAsParallelCapable();
    }

    private final AegContainerReader container;

    AegClassLoader(URL[] urls, AegContainerReader container, ClassLoader parent) {
        super(urls, parent);
        this.container = container;
    }

    @Override
    protected Class<?> findClass(String name) throws ClassNotFoundException {
        String path = name.replace('.', '/') + ".class";
        URL url = findResource(path);
        if (url == null) {
            throw new ClassNotFoundException(name);
        }
        byte[] raw;
        try {
            raw = AegContainerReader.readAll(url.openStream());
        } catch (IOException e) {
            throw new ClassNotFoundException(name, e);
        }
        byte[] plain = container == null ? null : container.wholeClass(name.replace('.', '/'));
        byte[] use = plain != null ? plain : raw;
        if (plain != null) {
            AegCrypto.wipe(raw);
        }
        int dot = name.lastIndexOf('.');
        if (dot > 0) {
            String pkg = name.substring(0, dot);
            if (getPackage(pkg) == null) {
                try {
                    definePackage(pkg, null, null, null, null, null, null, null);
                } catch (IllegalArgumentException ignore) {
                    // 并发定义同一包：忽略
                }
            }
        }
        return defineClass(name, use, 0, use.length);
    }
}
