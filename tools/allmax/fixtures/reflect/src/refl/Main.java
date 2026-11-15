package refl;

import java.lang.reflect.Field;
import java.lang.reflect.Method;

public class Main {
    public static void main(String[] args) throws Exception {
        Class<?> c = Class.forName("refl.Target");
        Object t = c.getDeclaredConstructor().newInstance();

        Method compute = c.getDeclaredMethod("compute", int.class);
        int r1 = (Integer) compute.invoke(t, 10);

        Method hidden = c.getDeclaredMethod("hidden", int.class);
        hidden.setAccessible(true);
        int r2 = (Integer) hidden.invoke(t, 1);

        Field secret = c.getDeclaredField("secret");
        secret.setAccessible(true);
        secret.setInt(t, 7);
        int r3 = (Integer) compute.invoke(t, 10);

        Field label = c.getDeclaredField("label");
        label.setAccessible(true);
        String s = (String) label.get(t);

        System.out.println("ok reflect " + r1 + "," + r2 + "," + r3 + "," + s);
    }
}
