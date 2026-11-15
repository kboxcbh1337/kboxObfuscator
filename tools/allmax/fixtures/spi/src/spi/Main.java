package spi;

import java.util.ArrayList;
import java.util.List;
import java.util.ServiceLoader;

public class Main {
    public static void main(String[] args) {
        List<String> names = new ArrayList<>();
        for (Plugin p : ServiceLoader.load(Plugin.class)) {
            names.add(p.name());
        }
        java.util.Collections.sort(names);
        System.out.println("ok spi " + names);
    }
}
