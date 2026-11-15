package com.kbox.core.verification;

import java.util.Random;

/** JNI differential tests use the executing JVM as the arithmetic oracle. */
public final class NativeSemanticsRegression {
    private static native long eval(int op, long a, long b);
    private static native long convert(int op, double x);
    private static native void monitor(Object o, boolean exitOnly);
    private static native int caughtMonitorNull();
    private static int checks;
    private static void equal(long expected, long actual) {
        checks++;
        if (expected != actual) throw new AssertionError(expected + " != " + actual);
    }
    private static void ints(int a, int b) {
        equal(a+b,eval(0x60,a,b)); equal(a-b,eval(0x64,a,b)); equal(a*b,eval(0x68,a,b));
        equal(-a,eval(0x74,a,0)); equal(a<<b,eval(0x78,a,b));
        equal(a>>b,eval(0x7A,a,b)); equal(a>>>b,eval(0x7C,a,b));
        if (b != 0) { equal(a/b,eval(0x6C,a,b)); equal(a%b,eval(0x70,a,b)); }
    }
    private static void longs(long a, long b) {
        equal(a+b,eval(0x61,a,b)); equal(a-b,eval(0x65,a,b)); equal(a*b,eval(0x69,a,b));
        equal(-a,eval(0x75,a,0)); equal(a<<b,eval(0x79,a,b));
        equal(a>>b,eval(0x7B,a,b)); equal(a>>>b,eval(0x7D,a,b));
        if (b != 0) { equal(a/b,eval(0x6D,a,b)); equal(a%b,eval(0x71,a,b)); }
    }
    private static void throwsType(Class<? extends Throwable> type, Runnable call) {
        checks++;
        try { call.run(); } catch (Throwable e) {
            if (type.isInstance(e)) return;
            throw new AssertionError("wrong exception", e);
        }
        throw new AssertionError("missing " + type.getName());
    }
    public static void main(String[] args) {
        System.load(args[0]);
        int[] ints = {Integer.MIN_VALUE,Integer.MAX_VALUE,-1,0,1,31,32,33,-32};
        long[] longs = {Long.MIN_VALUE,Long.MAX_VALUE,-1,0,1,63,64,65,-64};
        for (int a : ints) for (int b : ints) ints(a,b);
        for (long a : longs) for (long b : longs) longs(a,b);
        Random r = new Random(0x4B424F58L);
        for (int i=0;i<10000;i++) { ints(r.nextInt(),r.nextInt()); longs(r.nextLong(),r.nextLong()); }
        for (double x : new double[]{Double.NaN,Double.POSITIVE_INFINITY,Double.NEGATIVE_INFINITY,
                0,-0.0,1.9,-1.9,2147483647.0,2147483648.0,-2147483649.0,
                9223372036854775808.0,-9223372036854775808.0,Double.MAX_VALUE,
                Math.nextDown(9223372036854775808.0)}) {
            equal((int)x,convert(0x8E,x)); equal((long)x,convert(0x8F,x));
            equal((int)(float)x,convert(0x8B,x)); equal((long)(float)x,convert(0x8C,x));
        }
        throwsType(NullPointerException.class, () -> monitor(null,false));
        throwsType(NullPointerException.class, () -> monitor(null,true));
        throwsType(IllegalMonitorStateException.class, () -> monitor(new Object(),true));
        throwsType(ArithmeticException.class, () -> eval(0x6C,1,0));
        throwsType(ArithmeticException.class, () -> eval(0x6D,1,0));
        monitor(new Object(),false); checks++;
        equal(5,caughtMonitorNull());
        System.out.println("Native semantics: PASS checks=" + checks);
    }
}
