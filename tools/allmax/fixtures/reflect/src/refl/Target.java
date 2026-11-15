package refl;

public class Target {
    private int secret = 41;
    private String label = "target";

    public int compute(int x) {
        return x * 2 + secret;
    }

    public String label() {
        return label;
    }

    private int hidden(int a) {
        return a + secret;
    }
}
