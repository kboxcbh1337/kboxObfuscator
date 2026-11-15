package dyn;

import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Proxy;
import java.util.function.Supplier;

/** Dynamic-loading fixture: java.lang.reflect.Proxy, Class.forName through the
 *  context class loader, and a lambda-created instance. Exercises the paths
 *  that break when renames are not applied consistently across name lookup. */
public class Main {
    public interface Greeter {
        String greet(String who);
        int twice(int v);
    }

    static final class Hidden {
        String text() { return "hidden"; }
    }

    public static void main(String[] args) throws Exception {
        InvocationHandler h = (proxy, method, margs) -> {
            if (margs == null || margs.length == 0) return "noarg";
            if (margs[0] instanceof String) return "hi:" + margs[0];
            return ((Integer) margs[0]) * 2;
        };
        Greeter g = (Greeter) Proxy.newProxyInstance(
                Greeter.class.getClassLoader(), new Class<?>[]{Greeter.class}, h);

        StringBuilder sb = new StringBuilder();
        sb.append(g.greet("abc")).append('|').append(g.twice(21)).append('|');
        Class<?> c = Class.forName(Main.class.getName(), true,
                Thread.currentThread().getContextClassLoader());
        sb.append("same=").append(c == Main.class).append('|');
        Supplier<String> s = () -> new Hidden().text();
        sb.append("lambda=").append(s.get()).append('|');
        sb.append("iface=").append(Greeter.class.isInterface());
        System.out.println(sb.toString());
    }
}
