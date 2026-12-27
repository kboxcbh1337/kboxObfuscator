package com.kbox.core.vmp;

/** Small deterministic fixture used by independent seven-engine tests. */
public final class HeteroChainFixture {
    private HeteroChainFixture() {}

    public static int calc(int a, int b) { return a * 7 + b * 3 - 5; }

    public static int chainA(int x) { return chainB(x + 1); }
    public static int chainB(int x) { return chainC(x * 2); }
    public static int chainC(int x) { return chainD(x + 3); }
    public static int chainD(int x) { return chainE(x - 1); }
    public static int chainE(int x) { return chainF(x ^ 7); }
    public static int chainF(int x) { return chainG(x + 4); }
    public static int chainG(int x) { return x * 3; }
}
