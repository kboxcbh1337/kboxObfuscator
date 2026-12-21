package com.kbox.core.cfg;

import org.junit.Test;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.MethodNode;
import java.io.File;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.util.Iterator;
import static org.junit.Assert.*;

public class CfgGraphDispatcherTest {
    private static byte[] compile(String name, String src) throws Exception {
        javax.tools.JavaCompiler jc = javax.tools.ToolProvider.getSystemJavaCompiler();
        File dir = Files.createTempDirectory("kbox-gcfg-").toFile();
        File f = new File(dir, name + ".java");
        Files.write(f.toPath(), src.getBytes("UTF-8"));
        assertEquals(0, jc.run(null, null, null, "-g", "-d", dir.getAbsolutePath(), f.getAbsolutePath()));
        return Files.readAllBytes(new File(dir, name + ".class").toPath());
    }
    private static ClassNode parse(byte[] bytes) {
        ClassNode cn = new ClassNode(); new org.objectweb.asm.ClassReader(bytes).accept(cn, 0); return cn;
    }
    private static byte[] write(ClassNode cn) {
        for (MethodNode mn : cn.methods) {
            Iterator<AbstractInsnNode> it = mn.instructions.iterator();
            while (it.hasNext()) if (it.next() instanceof FrameNode) it.remove();
        }
        org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(org.objectweb.asm.ClassWriter.COMPUTE_FRAMES) {
            protected ClassLoader getClassLoader() { return CfgGraphDispatcherTest.class.getClassLoader(); }
        };
        cn.accept(cw); return cw.toByteArray();
    }
    private static Class<?> load(String name, byte[] bytes) {
        return new ClassLoader(CfgGraphDispatcherTest.class.getClassLoader()) {
            Class<?> d() { return defineClass(name, bytes, 0, bytes.length); }
        }.d();
    }
    private static int rewriteAll(ClassNode cn) {
        int n = 0;
        for (MethodNode mn : cn.methods) {
            if (mn.name.startsWith("<")) continue;
            if (CfgGraphDispatcher.rewrite(mn, com.kbox.core.util.DetRandom.of("cfg-graph-test", cn.name + "#" + mn.name), 80)) n++;
        }
        return n;
    }
    private static boolean hasDispatch(ClassNode cn, String method) {
        for (MethodNode mn : cn.methods) if (mn.name.equals(method)) {
            for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null; ins = ins.getNext()) {
                if (ins.getOpcode() == Opcodes.LOOKUPSWITCH) return true;
            }
        }
        return false;
    }

    @Test public void differentialArithmeticLoopsRecursionAndArrays() throws Exception {
        String src = "public class Fx {"
                + "public static int f(int n){ int s=0; for(int i=0;i<n;i++){ if((i&1)==0) s+=(i*i)%7; else s-=i; } return s; }"
                + "public static long lng(long a,long b){ if(a>b) return (a*31L)^b; return (b*17L)-a; }"
                + "public static int rec(int n){ if(n<=1) return n; return rec(n-1)+rec(n-2); }"
                + "public static int arr(int n){ int[] a=new int[n]; for(int i=0;i<n;i++) a[i]=i*i; int s=0; for(int v:a) s+=v; return s; }"
                + "public static int obj(int a,int b){ StringBuilder s=new StringBuilder(); for(int i=0;i<a;i++) s.append(i).append('-'); return s.length()+b; }"
                + "}";
        byte[] original = compile("Fx", src);
        ClassNode cn = parse(original);
        assertTrue("expected rewritten methods", rewriteAll(cn) >= 4);
        byte[] out = write(cn);
        Class<?> a = load("Fx", original), b = load("Fx", out);
        assertTrue(hasDispatch(cn, "f"));
        for (int x : new int[]{0, 1, 2, 5, 11, -3}) {
            Method ma = a.getDeclaredMethod("f", int.class), mb = b.getDeclaredMethod("f", int.class);
            assertEquals(ma.invoke(null, x), mb.invoke(null, x));
            assertEquals(a.getDeclaredMethod("arr", int.class).invoke(null, Math.max(0, x)),
                    b.getDeclaredMethod("arr", int.class).invoke(null, Math.max(0, x)));
            if (x >= 0 && x < 15) assertEquals(a.getDeclaredMethod("rec", int.class).invoke(null, x),
                    b.getDeclaredMethod("rec", int.class).invoke(null, x));
            if (x >= 0) assertEquals(a.getDeclaredMethod("obj", int.class, int.class).invoke(null, x, 7),
                    b.getDeclaredMethod("obj", int.class, int.class).invoke(null, x, 7));
        }
        for (long x : new long[]{-100, -1, 0, 5, 9999}) for (long y : new long[]{-7, 0, 3, 100}) {
            assertEquals(a.getDeclaredMethod("lng", long.class, long.class).invoke(null, x, y),
                    b.getDeclaredMethod("lng", long.class, long.class).invoke(null, x, y));
        }
    }

    @Test public void rejectsExceptionSwitchSyncCtorAndTolerantUnsupported() throws Exception {
        String src = "public class Fx { public int v; public Fx(int x){ if(x>0) v=x; else v=-x; }"
                + "public static int sync(int n){ synchronized(Fx.class){ return n>0?n:-n; } }"
                + "public static int sw(int n){ switch(n){case 0:return 1;case 1:return 2;default:return 3;} }"
                + "public static int tc(int n){ try { return n>0?10/n:-1; } catch(ArithmeticException e){ return -2; } }"
                + "}";
        ClassNode cn = parse(compile("Fx", src));
        for (MethodNode mn : cn.methods) {
            int before = mn.instructions.size();
            boolean got = CfgGraphDispatcher.rewrite(mn, com.kbox.core.util.DetRandom.of("cfg-graph-test", "reject"), 80);
            assertFalse("must reject " + mn.name, got);
            assertEquals(before, mn.instructions.size());
        }
    }

    @Test public void concurrentExecutionAndNonRepeatableState() throws Exception {
        String src = "public class Fx { public static int f(int n){ int s=1; for(int i=0;i<n;i++){ if((i&3)==0) s+=i; else s^=i+3; } return s; } }";
        byte[] original = compile("Fx", src);
        ClassNode cn = parse(original); assertTrue(rewriteAll(cn) > 0); byte[] out = write(cn);
        final Class<?> c = load("Fx", out);
        final Method m = c.getDeclaredMethod("f", int.class);
        java.util.concurrent.ExecutorService ex = java.util.concurrent.Executors.newFixedThreadPool(8);
        try {
            java.util.List<java.util.concurrent.Future<Boolean>> fs = new java.util.ArrayList<java.util.concurrent.Future<Boolean>>();
            for (int t = 0; t < 64; t++) fs.add(ex.submit(new java.util.concurrent.Callable<Boolean>() {
                public Boolean call() throws Exception {
                    for (int i = 0; i < 100; i++) if (((Integer) m.invoke(null, 37)).intValue() != ((Integer) originalInvoke(37)).intValue()) return false;
                    return true;
                }
            }));
            for (java.util.concurrent.Future<Boolean> f : fs) assertTrue(f.get());
        } finally { ex.shutdownNow(); }
    }
    private static Object originalInvoke(int n) throws Exception {
        // expected value for the deterministic source above
        int s = 1; for (int i = 0; i < n; i++) { if ((i & 3) == 0) s += i; else s ^= i + 3; } return Integer.valueOf(s);
    }
}
