package com.kbox.runtime;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Registry for independently virtualized methods that may call one another
 * across VM-A..VM-G. Keys use JVM internal owner names and exact descriptors.
 */
public final class VmLinkRegistry {
    private VmLinkRegistry() {}

    private static final ConcurrentHashMap<String, HeteroVmpRuntime.HeteroMethod> METHODS =
            new ConcurrentHashMap<String, HeteroVmpRuntime.HeteroMethod>();

    public static String key(String owner, String name, String desc) {
        if (owner == null || name == null || desc == null) {
            throw new IllegalArgumentException("link key metadata must not be null");
        }
        return owner.replace('.', '/') + "#" + name + "#" + desc;
    }

    public static void register(String owner, String name, String desc,
                                HeteroVmpRuntime.HeteroMethod method) {
        if (method == null) throw new NullPointerException("method");
        METHODS.put(key(owner, name, desc), method);
        method.ownerInternalName = owner.replace('.', '/');
        method.methodName = name;
        method.methodDesc = desc;
    }

    public static void unregister(String owner, String name, String desc) {
        METHODS.remove(key(owner, name, desc));
    }

    public static HeteroVmpRuntime.HeteroMethod findExact(String owner, String name, String desc) {
        return METHODS.get(key(owner, name, desc));
    }

    public static HeteroVmpRuntime.HeteroMethod findExact(Class<?> owner, String name, String desc) {
        if (owner == null) return null;
        HeteroVmpRuntime.HeteroMethod m = findExact(owner.getName(), name, desc);
        if (m != null) return m;
        Class<?> sup = owner.getSuperclass();
        while (sup != null) {
            m = findExact(sup.getName(), name, desc);
            if (m != null) return m;
            sup = sup.getSuperclass();
        }
        return null;
    }

    public static HeteroVmpRuntime.HeteroMethod findVirtual(Class<?> cpOwner, String name,
                                                           String desc, Object receiver) {
        if (receiver != null) {
            HeteroVmpRuntime.HeteroMethod m = walkReceiver(receiver.getClass(), name, desc);
            if (m != null) return m;
        }
        if (cpOwner != null) {
            HeteroVmpRuntime.HeteroMethod m = walkReceiver(cpOwner, name, desc);
            if (m != null) return m;
        }
        return null;
    }

    private static HeteroVmpRuntime.HeteroMethod walkReceiver(Class<?> type, String name,
                                                             String desc) {
        Class<?> c = type;
        while (c != null) {
            HeteroVmpRuntime.HeteroMethod m = findExact(c.getName(), name, desc);
            if (m != null) return m;
            List<Class<?>> interfaces = new ArrayList<Class<?>>();
            collectInterfaces(c, interfaces);
            for (Class<?> itf : interfaces) {
                m = findExact(itf.getName(), name, desc);
                if (m != null) return m;
            }
            c = c.getSuperclass();
        }
        return null;
    }

    private static void collectInterfaces(Class<?> type, List<Class<?>> out) {
        if (type == null) return;
        Class<?>[] direct = type.getInterfaces();
        for (Class<?> itf : direct) {
            if (!out.contains(itf)) {
                out.add(itf);
                collectInterfaces(itf, out);
            }
        }
    }

    public static int size() { return METHODS.size(); }

    public static void clear() { METHODS.clear(); }
}
