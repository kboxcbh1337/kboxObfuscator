package bench;

import java.util.Arrays;
import java.util.Locale;

public final class Benchmark {
    private static volatile long blackhole;

    private Benchmark() { }

    public static void main(String[] args) {
        int warmupCalls = Integer.parseInt(args[0]);
        int iterations = Integer.parseInt(args[1]);
        int samples = Integer.parseInt(args[2]);
        int loopCount = Integer.parseInt(args[3]);

        for (int i = 0; i < 5; i++) blackhole = run(warmupCalls, loopCount);

        long[] nsPerCall = new long[samples];
        long checksum = 0;
        for (int s = 0; s < samples; s++) {
            long start = System.nanoTime();
            long result = run(iterations, loopCount);
            long elapsed = System.nanoTime() - start;
            blackhole = result;
            checksum += result;
            nsPerCall[s] = elapsed / iterations;
        }
        Arrays.sort(nsPerCall);
        long median = nsPerCall[nsPerCall.length / 2];
        StringBuilder raw = new StringBuilder();
        for (int i = 0; i < nsPerCall.length; i++) {
            if (i != 0) raw.append(';');
            raw.append(nsPerCall[i]);
        }
        System.out.printf(Locale.ROOT, "BENCH,%d,%d,%s%n", median, checksum, raw);
    }

    private static long run(int calls, int loopCount) {
        long sum = 0;
        for (int i = 0; i < calls; i++) {
            sum += Kernel.compute(loopCount + (i & 15));
        }
        return sum;
    }
}
