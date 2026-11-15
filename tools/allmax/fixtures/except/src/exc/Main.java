package exc;

/** Exception-handling fixture: multi-catch, finally, try-with-resources,
 *  nested try/rethrow. These shapes constrain the flattener (handler edges)
 *  and the exception-jump pass, so they are the natural regression net for
 *  control-flow work. */
public class Main {
    static int finallyCount;

    static class Res implements AutoCloseable {
        final String id;
        final StringBuilder log;

        Res(String id, StringBuilder log) {
            this.id = id;
            this.log = log;
            log.append("open:").append(id);
        }

        public void close() {
            log.append("|close:").append(id);
            finallyCount++;
        }

        int work(int v) {
            if (v < 0) throw new IllegalArgumentException("neg" + v);
            return v * 2;
        }
    }

    static String classify(int v) {
        try {
            if (v == 0) throw new IllegalArgumentException("zero");
            if (v < 0) throw new IllegalStateException("neg");
            return "pos" + (100 / v);
        } catch (IllegalArgumentException e) {
            return "IAE:" + e.getMessage();
        } catch (IllegalStateException e) {
            return "ISE:" + e.getMessage();
        } finally {
            finallyCount++;
        }
    }

    static String twr(int v) {
        StringBuilder log = new StringBuilder();
        try (Res a = new Res("a", log); Res b = new Res("b", log)) {
            log.append("|w=").append(a.work(v));
        } catch (IllegalArgumentException e) {
            log.append("|caught:").append(e.getMessage());
        }
        return log.toString();
    }

    static String multi(int v) {
        try {
            if (v == 1) throw new java.io.IOException("io");
            if (v == 2) throw new NumberFormatException("nf");
            return "none";
        } catch (java.io.IOException | NumberFormatException e) {
            return e.getClass().getSimpleName() + "-" + e.getMessage();
        }
    }

    static int nested(int v) {
        int r = 0;
        try {
            try {
                r = 10 / (v - 1);
            } catch (ArithmeticException e) {
                throw new RuntimeException("wrap", e);
            }
        } catch (RuntimeException e) {
            r = -1;
        } finally {
            finallyCount++;
        }
        return r;
    }

    public static void main(String[] args) {
        StringBuilder sb = new StringBuilder();
        sb.append(classify(4)).append('|').append(classify(0)).append('|')
                .append(classify(-3)).append('|');
        sb.append(twr(5)).append('|');
        sb.append(twr(-2)).append('|');
        sb.append(multi(1)).append(',').append(multi(2)).append(',')
                .append(multi(3)).append('|');
        sb.append("nested=").append(nested(1)).append(',').append(nested(3)).append('|');
        sb.append("finally=").append(finallyCount);
        System.out.println(sb.toString());
    }
}
