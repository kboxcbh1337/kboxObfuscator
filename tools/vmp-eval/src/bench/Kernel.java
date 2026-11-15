package bench;

public final class Kernel {
    private Kernel() { }

    public static int compute(int count) {
        int accumulator = 1;
        for (int i = 0; i < count; i++) {
            accumulator = (accumulator * 31) ^ (i + (i >>> 2));
        }
        return accumulator;
    }
}
