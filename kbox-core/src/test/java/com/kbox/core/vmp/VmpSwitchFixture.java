package com.kbox.core.vmp;

/** Fixture for NextGen1219 switch / multi-array lowering (compiled by Maven). */
public final class VmpSwitchFixture {
    private VmpSwitchFixture() { }

    /** Dense switch: javac emits TABLESWITCH for this shape. */
    public static int dense(int k) {
        switch (k) {
            case 1: return 10;
            case 2: return 20;
            case 3: return 30;
            case 4: return 40;
            case 5: return 50;
            default: return -1;
        }
    }

    /** Sparse switch: javac emits LOOKUPSWITCH. */
    public static int sparse(int k) {
        switch (k) {
            case -1000: return 7;
            case 13: return 8;
            case 999999: return 9;
            default: return 0;
        }
    }

    /** Two-dimensional allocation (MULTIANEWARRAY dims=2). */
    public static int[][] grid(int rows, int cols) {
        return new int[rows][cols];
    }

    /** One-dimensional multi-array allocation (MULTIANEWARRAY dims=1). */
    public static String[] words(int n) {
        return new String[n];
    }

    /** Three dimensions: must be reported unsupported and left untouched. */
    public static int[][][] cube(int a, int b, int c) {
        return new int[a][b][c];
    }

    public static int sumGrid(int rows, int cols) {
        int[][] g = grid(rows, cols);
        for (int i = 0; i < rows; i++) {
            for (int j = 0; j < cols; j++) g[i][j] = i * cols + j;
        }
        int s = 0;
        for (int i = 0; i < rows; i++) for (int j = 0; j < cols; j++) s += g[i][j];
        return s;
    }
}