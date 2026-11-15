package j17;

public class Main {
    public record Point(int x, int y) {
        public int sum() { return x + y; }
    }

    public sealed interface Event permits Click, Key {
        int code();
    }

    public record Click(int x, int y) implements Event {
        public int code() { return x * 100 + y; }
    }

    public record Key(int k) implements Event {
        public int code() { return k; }
    }

    static String describe(Event e) {
        if (e instanceof Click c) return "click:" + c.x() + "," + c.y();
        if (e instanceof Key k) return "key:" + k.k();
        return "unknown";
    }

    public static void main(String[] args) {
        Point p = new Point(3, 4);
        Event e = new Click(1, 2);
        String text = """
                j17-block
                """.trim();
        System.out.println("ok j17 " + p + " sum=" + p.sum() + " " + describe(e)
                + " code=" + e.code() + " " + text);
    }
}
