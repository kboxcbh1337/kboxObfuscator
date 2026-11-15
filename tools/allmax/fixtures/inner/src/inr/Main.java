package inr;

/** Nested-class fixture: inner / static-nested / local / anonymous classes,
 *  enum constants with bodies, interface default methods and static-init
 *  ordering. All of these are separate synthetic class files at the bytecode
 *  level, so they must survive renaming and pass selection consistently. */
interface Op {
    int apply(int x);

    default Op then(Op o) {
        return v -> o.apply(apply(v));
    }
}

enum Mode {
    FAST {
        int scale() { return 2; }
    },
    SLOW {
        int scale() { return 5; }
    };

    abstract int scale();
}

public class Main {
    static final StringBuilder TRACE = new StringBuilder();

    static {
        TRACE.append("clinit");
    }

    static class Outer {
        final int base;

        Outer(int b) {
            this.base = b;
        }

        class Inner {
            int value() { return base * 3; }
        }

        static class Nested {
            int value() { return 9; }
        }
    }

    static int local(int seed) {
        class Local implements Op {
            public int apply(int x) { return x + seed; }
        }
        Op o = new Local();
        return o.apply(seed);
    }

    public static void main(String[] args) {
        StringBuilder sb = new StringBuilder();
        sb.append(TRACE).append('|');
        Outer o = new Outer(4);
        sb.append("inner=").append(o.new Inner().value()).append('|');
        sb.append("nested=").append(new Outer.Nested().value()).append('|');
        sb.append("local=").append(local(5)).append('|');
        Op twice = new Op() {
            public int apply(int x) { return x * 2; }
        };
        Op chain = twice.then(x -> x + 1);
        sb.append("chain=").append(chain.apply(10)).append('|');
        sb.append("enum=").append(Mode.FAST.scale() + Mode.SLOW.scale()).append('|');
        Mode m = Mode.SLOW;
        sb.append("switch=");
        switch (m) {
            case FAST:
                sb.append('f');
                break;
            default:
                sb.append('s');
        }
        sb.append('|');
        final int[] acc = {0};
        Runnable r = new Runnable() {
            public void run() { acc[0] += 7; }
        };
        r.run();
        sb.append("anon=").append(acc[0]).append('|');
        sb.append("iface=").append(Op.class.isInterface());
        System.out.println(sb.toString());
    }
}
