package indy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.IntSupplier;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/** invokedynamic-heavy fixture: lambdas, method references, Optional chains,
 *  comparator composition and collector pipelines. Every lambda/reference
 *  compiles to invokedynamic + bootstrap methods, which is the shape that
 *  historically broke indy-rewriting passes (JNIC indy exclusion, KboxIndy). */
public class Main {
    static int mul(int a, int b) {
        return a * b;
    }

    static boolean isPrime(int n) {
        if (n < 2) return false;
        for (int d = 2; d * d <= n; d++) {
            if (n % d == 0) return false;
        }
        return true;
    }

    public static void main(String[] args) {
        StringBuilder sb = new StringBuilder();

        // Plain lambdas across shapes (Runnable, Supplier, Function, BiFunction).
        Runnable r = () -> { };
        r.run();
        IntSupplier sup = () -> 42;
        sb.append("sup=").append(sup.getAsInt()).append('|');

        Function<Integer, Integer> square = v -> v * v;
        BiFunction<Integer, Integer, Integer> m = Main::mul;
        sb.append("mref=").append(m.apply(3, square.apply(4))).append('|');

        // Method references: static, bound, unbound, constructor.
        List<String> names = new ArrayList<>(Arrays.asList("carol", "alice", "bob"));
        names.sort(Comparator.comparing(String::length).thenComparing(Comparator.naturalOrder()));
        sb.append("sorted=").append(names).append('|');

        // Optional chains (heavy indy + control flow mix).
        Optional<String> o1 = Optional.of("x");
        Optional<String> o2 = Optional.<String>empty();
        sb.append("opt=")
                .append(o1.map(s -> s + "!").orElse("none")).append(',')
                .append(o2.map(String::toUpperCase).orElse("none")).append('|');

        // Stream pipeline with boxed math + filter + collect.
        List<Integer> primes = IntStream.rangeClosed(2, 30)
                .filter(Main::isPrime)
                .boxed()
                .collect(Collectors.toList());
        sb.append("primes=").append(primes).append('|');

        int aggr = IntStream.of(5, 3, 9, 1).map(v -> v * 2).reduce(0, Integer::sum);
        sb.append("reduce=").append(aggr).append('|');

        // Lambda capturing mutable local (closure state).
        int[] acc = {0};
        Function<Integer, Integer> accumulate = v -> { acc[0] += v; return acc[0]; };
        accumulate.apply(5);
        accumulate.apply(7);
        sb.append("closure=").append(acc[0]).append('|');

        // Chained conditional lambdas inside a loop.
        Function<Integer, String> classify = v -> {
            if (v < 0) return "neg";
            if (v == 0) return "zero";
            return v % 2 == 0 ? "even" : "odd";
        };
        StringBuilder cls = new StringBuilder();
        for (int v = -2; v <= 3; v++) cls.append(classify.apply(v)).append(';');
        sb.append("classify=").append(cls);

        System.out.println(sb.toString());
    }
}
