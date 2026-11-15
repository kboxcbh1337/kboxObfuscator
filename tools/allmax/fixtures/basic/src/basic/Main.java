package basic;

import java.util.ArrayList;
import java.util.List;
import java.util.function.IntUnaryOperator;

interface Shape {
    int area();
    default String tag() { return "shape:" + area(); }
}

enum Color {
    RED(1), GREEN(2), BLUE(3);
    final int code;
    Color(int c) { this.code = c; }
}

public class Main {
    static final String PREFIX = "basic";
    static int staticInit;

    static {
        staticInit = 7;
    }

    static class Square implements Shape {
        final int side;
        Square(int s) { this.side = s; }
        public int area() { return side * side; }
    }

    static int denseSwitch(int x) {
        switch (x) {
            case 0: return 10;
            case 1: return 11;
            case 2: return 12;
            case 3: return 13;
            case 4: return 14;
            case 5: return 15;
            default: return -1;
        }
    }

    static int sparseSwitch(int x) {
        switch (x) {
            case 1: return 100;
            case 1000: return 200;
            case 100000: return 300;
            default: return 0;
        }
    }

    static int loops(int n) {
        int s = 0;
        for (int i = 0; i < n; i++) {
            if ((i & 1) == 0) s += i; else s -= i;
        }
        int j = 0;
        while (j < 5) { s += j; j++; }
        do { s++; } while (s % 17 != 0);
        return s;
    }

    static int varargs(int... xs) {
        int t = 0;
        for (int x : xs) t += x;
        return t;
    }

    static String guarded(int x) {
        try {
            if (x == 0) throw new IllegalStateException("zero");
            return "ok" + (100 / x);
        } catch (IllegalStateException e) {
            return "caught:" + e.getMessage();
        } finally {
            staticInit++;
        }
    }

    static long wide(long a, int b) {
        long r = a * 31L + b;
        r ^= (r << 7);
        r += (r >>> 3);
        return r;
    }

    public static void main(String[] args) {
        StringBuilder sb = new StringBuilder();
        sb.append(guarded(4)).append('|').append(guarded(0)).append('|');
        sb.append("sum=").append(PREFIX + "-" + varargs(1, 2, 3, 4)).append('|');
        sb.append("loop=").append(loops(20)).append('|');
        sb.append("dense=").append(denseSwitch(3)).append(',').append(denseSwitch(9)).append('|');
        sb.append("sparse=").append(sparseSwitch(1000)).append('|');
        int[][] grid = new int[3][3];
        for (int i = 0; i < 3; i++)
            for (int j = 0; j < 3; j++) grid[i][j] = i * j;
        sb.append("grid=").append(grid[2][2]).append('|');
        IntUnaryOperator op = v -> v * 3 + 1;
        List<Integer> xs = new ArrayList<>();
        xs.add(op.applyAsInt(5));
        xs.add(op.andThen(v -> v - 2).applyAsInt(5));
        sb.append("lambda=").append(xs).append('|');
        Shape sh = new Square(6);
        sb.append(sh.tag()).append('|');
        Color c = Color.GREEN;
        String col;
        switch (c) {
            case RED: col = "r"; break;
            case GREEN: col = "g"; break;
            default: col = "b"; break;
        }
        sb.append("color=").append(col).append('|');
        Runnable r = new Runnable() {
            public void run() { staticInit += 5; }
        };
        r.run();
        sb.append("wide=").append(wide(123456789L, 77)).append('|');
        sb.append("static=").append(staticInit);
        System.out.println(sb.toString());
    }
}
