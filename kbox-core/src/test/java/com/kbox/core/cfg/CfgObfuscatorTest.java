package com.kbox.core.cfg;

import org.junit.Test;
import org.objectweb.asm.tree.*;
import java.io.File;
import java.lang.reflect.Method;
import java.nio.file.Files;
import static org.junit.Assert.*;

public class CfgObfuscatorTest {
    private static byte[] compile(String name, String src) throws Exception {
        javax.tools.JavaCompiler jc = javax.tools.ToolProvider.getSystemJavaCompiler();
        File dir = Files.createTempDirectory("kbox-cfg-").toFile();
        File f = new File(dir, name + ".java");
        Files.write(f.toPath(), src.getBytes("UTF-8"));
        assertEquals(0, jc.run(null, null, null, "-g", "-d", dir.getAbsolutePath(), f.getAbsolutePath()));
        return Files.readAllBytes(new File(dir, name + ".class").toPath());
    }

    private static ClassNode parse(byte[] bytes) {
        ClassNode cn = new ClassNode();
        new org.objectweb.asm.ClassReader(bytes).accept(cn, 0);
        return cn;
    }

    private static int obfuscate(ClassNode cn) {
        int total = 0;
        for (MethodNode mn : cn.methods) {
            if (!mn.name.startsWith("<")) total += CfgObfuscator.cloneGatedBlocks(
                    mn, com.kbox.core.util.DetRandom.of("cfg-test", cn.name), 3);
        }
        return total;
    }

    private static byte[] write(ClassNode cn) {
        for (MethodNode mn : cn.methods) {
            java.util.Iterator<AbstractInsnNode> it = mn.instructions.iterator();
            while (it.hasNext()) if (it.next() instanceof FrameNode) it.remove();
        }
        org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(org.objectweb.asm.ClassWriter.COMPUTE_FRAMES) {
            protected ClassLoader getClassLoader() { return CfgObfuscatorTest.class.getClassLoader(); }
        };
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static Object invoke(final byte[] bytes, String method, Object... args) throws Exception {
        Class<?> c = new ClassLoader(CfgObfuscatorTest.class.getClassLoader()) {
            Class<?> define() { return defineClass("Fx", bytes, 0, bytes.length); }
        }.define();
        for (Method m : c.getDeclaredMethods()) if (m.getName().equals(method)) { m.setAccessible(true); return m.invoke(null, args); }
        throw new NoSuchMethodException(method);
    }

    @Test public void arithmeticLoopLongMatch() throws Exception {
        String src = "public class Fx { public static int f(int n){ int s=0; for(int i=0;i<n;i++) s+=(i*i+3)%7; return s; } public static long g(long a,long b){ return (a*31L)^b; } }";
        byte[] original = compile("Fx", src);
        ClassNode cn = parse(original); int clones = obfuscate(cn); assertTrue("expected clones", clones > 0); byte[] out = write(cn);
        int expect=0; for(int i=0;i<10;i++) expect += (i*i+3)%7; assertEquals(expect, invoke(out, "f", 10)); assertEquals(((-123L*31L)^77L), invoke(out, "g", -123L, 77L));
    }

    private static int thread(ClassNode cn, int max) {
        int total = 0;
        for (MethodNode mn : cn.methods) {
            if (!mn.name.startsWith("<")) total += CfgObfuscator.threadBranches(
                    mn, com.kbox.core.util.DetRandom.of("cfg-thread", cn.name), max);
        }
        return total;
    }

    private static MethodNode find(ClassNode cn, String name) {
        for (MethodNode m : cn.methods) if (m.name.equals(name)) return m;
        throw new AssertionError("missing method " + name);
    }

    private static int[] runInts(byte[] bytes, String method, int[][] cases) throws Exception {
        Class<?> c = new ClassLoader(CfgObfuscatorTest.class.getClassLoader()) {
            Class<?> define() { return defineClass("Fx", bytes, 0, bytes.length); }
        }.define();
        Method m = null;
        for (Method x : c.getDeclaredMethods()) if (x.getName().equals(method)) m = x;
        assertNotNull(m); m.setAccessible(true);
        int[] out = new int[cases.length];
        for (int i = 0; i < cases.length; i++) out[i] = ((Number) m.invoke(null, (Object[]) toObjects(cases[i]))).intValue();
        return out;
    }

    private static Object[] toObjects(int[] xs) { Object[] o = new Object[xs.length]; for (int i=0;i<xs.length;i++) o[i]=xs[i]; return o; }
    @Test public void branchThreadingIfElseAndLoopDifferential() throws Exception {
        String src = "public class Fx {"
                + "public static int f(int n){ int s=0; for(int i=0;i<n;i++){ if((i&3)==0) s+=i*2; else if((i&1)==0) s-=i; else s+=7; } return s; }"
                + "public static int w(int n){ int r=0; int i=0; while(i<n){ r += (i%5==0)?13:((i%3==0)?-2:1); i++; } return r; }"
                + "public static int rec(int n){ if(n<=1) return 1; return n*rec(n-1)%1000003; }"
                + "public static int arr(int n){ int[] a=new int[n]; for(int i=0;i<n;i++) a[i]=i*i-3; int s=0; for(int x:a) if(x>0) s+=x; return s; }"
                + "public static int obj(int a,int b){ StringBuilder z=new StringBuilder(); for(int i=0;i<b;i++){ if((i&1)==0) z.append(a+i); else z.append('-'); } return z.toString().hashCode(); }"
                + "public static long lng(long n){ long s=0; for(long i=0;i<n;i++){ if((i&1L)==0L) s+=i*31L; else s^=i+7L; } return s; }"
                + "public static int sw(int n){ switch(n){case 1:return 4;case 3:return 8;default:return -1;} }"
                + "public static int sync(int n){ synchronized(Fx.class){ if(n>0) return n+3; return -n; } }"
                + "public static int tryc(int n){ try{ if(n>0) return 10/n; return -1; }catch(Exception e){ return -9; } }"
                + "}";
        byte[] original = compile("Fx", src);
        ClassNode cn = parse(original);
        int[] sitesByMethod = new int[cn.methods.size()];
        for (int mi = 0; mi < cn.methods.size(); mi++) {
            MethodNode one = cn.methods.get(mi);
            if (one.name.startsWith("<")) continue;
            int count = CfgObfuscator.threadBranches(one,
                    com.kbox.core.util.DetRandom.of("cfg-thread", cn.name), 40);
            sitesByMethod[mi] = count;
            write(cn);
        }
        int sites = 0;
        for (int x : sitesByMethod) sites += x;
        assertTrue("expected threaded branches", sites > 0);
        assertEquals("switch/synchronized/try-catch long must be rejected", 0,
                sitesByMethod[cn.methods.indexOf(find(cn, "sw"))] + sitesByMethod[cn.methods.indexOf(find(cn, "sync"))]
                        + sitesByMethod[cn.methods.indexOf(find(cn, "tryc"))] + sitesByMethod[cn.methods.indexOf(find(cn, "lng"))]);
        byte[] out = write(cn);
        int[][] cases = {{0},{1},{2},{5},{10},{31}};
        int[][] signed = {{-1},{0},{2}};
        assertArrayEquals(runInts(original, "f", cases), runInts(out, "f", cases));
        assertArrayEquals(runInts(original, "w", cases), runInts(out, "w", cases));
        assertArrayEquals(runInts(original, "rec", new int[][]{{0},{1},{5},{9}}),
                runInts(out, "rec", new int[][]{{0},{1},{5},{9}}));
        assertArrayEquals(runInts(original, "arr", cases), runInts(out, "arr", cases));
        assertArrayEquals(runInts(original, "obj", new int[][]{{1,0},{3,2},{9,7}}),
                runInts(out, "obj", new int[][]{{1,0},{3,2},{9,7}}));
        assertArrayEquals(runInts(original, "sw", signed), runInts(out, "sw", signed));
        assertArrayEquals(runInts(original, "sync", new int[][]{{0},{4},{-3}}),
                runInts(out, "sync", new int[][]{{0},{4},{-3}}));
        assertArrayEquals(runInts(original, "tryc", new int[][]{{0},{1},{2},{-1}}),
                runInts(out, "tryc", new int[][]{{0},{1},{2},{-1}}));
        Class<?> a = new ClassLoader(CfgObfuscatorTest.class.getClassLoader()) {
            Class<?> d(){ return defineClass("Fx", original, 0, original.length); }
        }.d();
        Class<?> b = new Loader("Fx", out).d();
        for (long x : new long[]{0,1,2,7,33,-5}) {
            assertEquals(a.getDeclaredMethod("lng", long.class).invoke(null, x),
                    b.getDeclaredMethod("lng", long.class).invoke(null, x));
        }
    }

    private static final class Loader extends ClassLoader {
        private final String name; private final byte[] bytes;
        Loader(String name, byte[] bytes){ super(CfgObfuscatorTest.class.getClassLoader()); this.name=name; this.bytes=bytes; }
        Class<?> d(){ return defineClass(name, bytes, 0, bytes.length); }
    }
}


