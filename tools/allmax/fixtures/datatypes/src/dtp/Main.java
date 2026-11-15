package dtp;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/** Data-type coverage: string switch, long/double/float math, narrow types,
 *  boxing, streams (invokedynamic) and instanceof. Guards the constant /
 *  string / control-flow passes against type-specific mishandling. */
public class Main {
    static String stringSwitch(String s) {
        switch (s) {
            case "alpha": return "A";
            case "beta": return "B";
            case "gamma": return "C";
            default: return "?";
        }
    }

    static long mixLong(long a, long b) {
        long r = a * 6364136223846793005L + b;
        r ^= (r >>> 33);
        return r;
    }

    static double mixDouble(double a, int n) {
        double r = a;
        for (int i = 0; i < n; i++) r = r * 1.5 + 0.25;
        return r;
    }

    static float mixFloat(float a) {
        float r = a;
        for (int i = 0; i < 4; i++) r = r * 1.25f - 0.5f;
        return r;
    }

    static int boxing(Integer a, int b) {
        return a + b;
    }

    public static void main(String[] args) {
        StringBuilder sb = new StringBuilder();
        sb.append(stringSwitch("beta")).append(stringSwitch("nope")).append('|');
        sb.append("long=").append(mixLong(123456789L, 42L)).append('|');
        sb.append(String.format(Locale.ROOT, "dbl=%.4f|", mixDouble(1.0, 8)));
        sb.append(String.format(Locale.ROOT, "flt=%.4f|", mixFloat(2.0f)));
        long[] la = new long[5];
        for (int i = 0; i < la.length; i++) la[i] = (long) i * 1000000007L;
        sb.append("lsum=").append(la[4]).append('|');
        double[] da = {0.5, 1.5, 2.5};
        double ds = 0;
        for (double d : da) ds += d;
        sb.append("dsum=").append(ds).append('|');
        char[] cs = "xyz".toCharArray();
        sb.append("chars=").append(cs.length).append(',').append((int) cs[2]).append('|');
        byte b = (byte) 200;
        short sh = (short) 70000;
        char ch = (char) 65;
        sb.append("narrow=").append(b).append(',').append(sh).append(',').append(ch).append('|');
        sb.append("box=").append(boxing(400, 30)).append('|');
        List<Integer> xs = IntStream.rangeClosed(1, 10).boxed().collect(Collectors.toList());
        List<Integer> ys = new ArrayList<>();
        for (Integer x : xs) if ((x & 1) == 0) ys.add(x * x);
        sb.append("stream=").append(ys).append('|');
        sb.append("ternary=").append(xs.size() > 5 ? "many" : "few").append('|');
        Object obj = "str";
        sb.append("inst=").append(obj instanceof CharSequence ? "cs" : "no").append('|');
        sb.append("shift=").append(-8 >> 1).append(',').append(-8 >>> 1).append(',')
                .append(1 << 5);
        System.out.println(sb.toString());
    }
}
