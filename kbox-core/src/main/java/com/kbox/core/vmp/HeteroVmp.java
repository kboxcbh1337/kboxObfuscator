package com.kbox.core.vmp;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Java-VMP heterogeneous architecture planner.
 *
 * <p>The JVM protection pipeline already owns independent stack/legacy (V1),
 * fixed-record stack (V2) and register-machine (V3) interpreters.  This class
 * selects one of seven heterogeneous frontends per method and build, and pairs
 * it with a compatible backend interpreter.  The runtime representation layer
 * (token encoding, dataflow packets, control-flow block table, hybrid decode,
 * or nested Meta decode program) is built by {@code HeteroVmpProgram} and
 * executed by {@code com.kbox.runtime.HeteroVmpRuntime}.</p>
 */
public final class HeteroVmp {

    private HeteroVmp() {}

    public static final int ARCH_COUNT = 7;
    public static final int BACKEND_V1 = 1;
    public static final int BACKEND_V2 = 2;
    public static final int BACKEND_V3 = 3;

    /** Camouflage role names (indices 0..6). */
    public static final String[] ROLES = {
            "business-logic",
            "data-processor",
            "state-manager",
            "scheduler",
            "token-codec",
            "hybrid-component",
            "runtime-helper"
    };

    /** Seven heterogeneous execution models. */
    public enum Arch {
        STACK(1, "A", "stack", "stack-based", 0, BACKEND_V1),
        REGISTER(2, "B", "register", "register-based", 2, BACKEND_V3),
        DATAFLOW(3, "C", "dataflow", "dataflow-based", 1, BACKEND_V3),
        CONTROL_FLOW(4, "D", "controlflow", "control-flow-based", 3, BACKEND_V2),
        TOKEN(5, "E", "token", "token-based", 4, BACKEND_V2),
        HYBRID(6, "F", "hybrid", "hybrid", 5, BACKEND_V3),
        META(7, "G", "meta", "meta-interpreter", 6, BACKEND_V3);

        public final int id;
        public final String key;
        public final String cliName;
        public final String model;
        public final int canonicalRole;
        public final int preferredBackend;

        Arch(int id, String key, String cliName, String model,
             int canonicalRole, int preferredBackend) {
            this.id = id;
            this.key = key;
            this.cliName = cliName;
            this.model = model;
            this.canonicalRole = canonicalRole;
            this.preferredBackend = preferredBackend;
        }
    }

    /** Per-method build plan carried in {@link VmpTranslator.Result}. */
    public static final class Plan {
        public Arch arch;
        public int role;
        public String roleName = "";
        public int seed;
        public int backendKind;
        public boolean dynamicMutation;
        public int couplingDepth;
        public int[] schedule = new int[0];
        public String desc = "";
    }

    /** Validate an architecture expression for config/CLI. */
    public static void validateSpec(String spec) {
        if (spec == null || spec.trim().isEmpty()) return;
        String low = spec.trim().toLowerCase(Locale.ROOT);
        if ("auto".equals(low) || "all".equals(low) || "off".equals(low) || "false".equals(low)) return;
        resolveExplicit(low);
    }

    /** Resolve a comma/plus separated list of architecture ids or names. */
    public static List<Arch> resolveExplicit(String spec) {
        List<Arch> out = new ArrayList<Arch>();
        Set<Arch> seen = EnumSet.noneOf(Arch.class);
        String[] parts = spec.trim().toLowerCase(Locale.ROOT).split("[,+\\s]+");
        for (String raw : parts) {
            String p = raw.trim();
            if (p.isEmpty()) continue;
            Arch a = tokenToArch(p);
            if (a == null) throw new IllegalArgumentException("unknown vmp architecture: " + raw);
            if (seen.add(a)) out.add(a);
        }
        if (out.isEmpty()) throw new IllegalArgumentException("empty vmp architecture selection");
        return out;
    }

    private static Arch tokenToArch(String p) {
        if ("a".equals(p) || "stack".equals(p) || "stack-based".equals(p)) return Arch.STACK;
        if ("b".equals(p) || "register".equals(p) || "reg".equals(p)
                || "register-based".equals(p)) return Arch.REGISTER;
        if ("c".equals(p) || "dataflow".equals(p) || "data-flow".equals(p)
                || "dataflow-based".equals(p)) return Arch.DATAFLOW;
        if ("d".equals(p) || "controlflow".equals(p) || "control-flow".equals(p)
                || "cfg".equals(p) || "control-flow-based".equals(p)) return Arch.CONTROL_FLOW;
        if ("e".equals(p) || "token".equals(p) || "token-based".equals(p)) return Arch.TOKEN;
        if ("f".equals(p) || "hybrid".equals(p)) return Arch.HYBRID;
        if ("g".equals(p) || "meta".equals(p) || "meta-interpreter".equals(p)
                || "metainterpreter".equals(p)) return Arch.META;
        return null;
    }

    public static Arch byId(int id) {
        for (Arch a : Arch.values()) if (a.id == id) return a;
        return Arch.STACK;
    }

    /**
     * Resolve architectures enabled for one build.  {@code auto} selects a
     * seed-dependent subset of 4..7 architectures; {@code all} enables all seven.
     */
    public static List<Arch> enabled(String spec, long buildSeed) {
        List<Arch> all = new ArrayList<Arch>();
        Collections.addAll(all, Arch.values());
        String low = spec == null ? "auto" : spec.trim().toLowerCase(Locale.ROOT);
        if (low.isEmpty() || "off".equals(low) || "false".equals(low)) return new ArrayList<Arch>();
        if ("all".equals(low)) {
            shuffle(all, buildSeed ^ 0x48564D41L);
            return all;
        }
        if (!"auto".equals(low)) {
            List<Arch> chosen = resolveExplicit(spec);
            shuffle(chosen, buildSeed ^ 0x48564D42L);
            return chosen;
        }
        shuffle(all, buildSeed ^ 0x48564D43L);
        int take = 4 + (int) ((mix(buildSeed ^ 0xA5A5BEEFL) >>> 33) & 3L);
        if (take > all.size()) take = all.size();
        return new ArrayList<Arch>(all.subList(0, take));
    }

    /** Pick an architecture for one method/candidate. */
    public static Arch pick(List<Arch> enabled, String methodKey, long buildSeed, int round) {
        if (enabled == null || enabled.isEmpty()) return Arch.STACK;
        if (enabled.size() == 1) return enabled.get(0);
        if (round <= 0) {
            int best = 0;
            long bestScore = Long.MIN_VALUE;
            for (int i = 0; i < enabled.size(); ++i) {
                Arch a = enabled.get(i);
                long h = mix(buildSeed ^ hash64(methodKey) ^ ((long) a.id * 0xD6E8FEB86659FD93L));
                long score = h;
                if (score > bestScore) {
                    bestScore = score;
                    best = i;
                }
            }
            return enabled.get(best);
        }
        int base = enabled.indexOf(pick(enabled, methodKey, buildSeed, 0));
        return enabled.get((base + round) % enabled.size());
    }

    /** Build a plan for one architecture/method. */
    public static Plan plan(Arch arch, String methodKey, long buildSeed,
                            boolean dynamicMutation, int camouflage,
                            int couplingDepth, List<Arch> enabled) {
        if (arch == null) arch = Arch.STACK;
        Plan p = new Plan();
        p.arch = arch;
        long h = mix(buildSeed ^ hash64(methodKey)
                ^ ((long) arch.id * 0x9E3779B97F4A7C15L));
        p.seed = (int) h;
        if (p.seed == 0) p.seed = 0x48564D21;
        p.dynamicMutation = dynamicMutation;
        p.couplingDepth = Math.max(0, Math.min(2, couplingDepth));
        int level = Math.max(0, Math.min(2, camouflage));
        int pickRole;
        if (level <= 0) {
            pickRole = arch.canonicalRole;
        } else {
            int r = (int) ((h >>> 40) & 0x7FFFFFFFL) % ROLES.length;
            pickRole = level == 1 ? (arch.canonicalRole + r) % ROLES.length : r;
        }
        p.role = pickRole;
        p.roleName = ROLES[pickRole];

        // Runtime representation mutation schedule.  Mode 0 is the primary arch;
        // later entries are equivalent alternate encodings of the same backend.
        List<Integer> sched = new ArrayList<Integer>();
        sched.add(Integer.valueOf(arch.id));
        if (dynamicMutation) {
            List<Arch> pool = new ArrayList<Arch>();
            if (enabled != null && !enabled.isEmpty()) pool.addAll(enabled);
            else for (Arch a : Arch.values()) pool.add(a);
            if (!pool.contains(arch)) pool.add(arch);
            shuffle(pool, h ^ 0x53434845L);
            int extra = 2 + (int) ((h >>> 33) & 1L);   // 2..3 extra modes
            for (Arch a : pool) {
                if (sched.size() >= 1 + extra) break;
                if (!sched.contains(Integer.valueOf(a.id))) sched.add(Integer.valueOf(a.id));
            }
        }
        p.schedule = new int[sched.size()];
        for (int i = 0; i < sched.size(); ++i) p.schedule[i] = sched.get(i).intValue();
        p.desc = arch.key + "/" + arch.model + "/" + p.roleName
                + "/" + (dynamicMutation ? "mutate" : "static")
                + "/couple" + p.couplingDepth;
        return p;
    }

    /**
     * Backend interpreter preference order for an architecture.  BrainfuckShield
     * is only compatible with V1, so it forces backend V1.
     */
    public static int[] backendOrder(Arch arch, int configuredIsa, boolean bfShield) {
        if (bfShield) return new int[] { BACKEND_V1 };
        switch (arch) {
            case STACK: return new int[] { BACKEND_V1, BACKEND_V2, BACKEND_V3 };
            case REGISTER: return new int[] { BACKEND_V3, BACKEND_V2, BACKEND_V1 };
            case DATAFLOW: return new int[] { BACKEND_V3, BACKEND_V2, BACKEND_V1 };
            case CONTROL_FLOW: return new int[] { BACKEND_V2, BACKEND_V3, BACKEND_V1 };
            case TOKEN: return new int[] { BACKEND_V2, BACKEND_V1, BACKEND_V3 };
            case HYBRID: return new int[] { BACKEND_V3, BACKEND_V2, BACKEND_V1 };
            case META: return new int[] { BACKEND_V3, BACKEND_V2, BACKEND_V1 };
            default: return new int[] { configuredIsa, BACKEND_V1, BACKEND_V2, BACKEND_V3 };
        }
    }

    private static void shuffle(List<Arch> xs, long seed) {
        long st = mix(seed | 1L);
        for (int i = xs.size() - 1; i > 0; --i) {
            st = mix(st + 0x9E3779B97F4A7C15L);
            int j = (int) ((st >>> 32) & 0x7FFFFFFFL) % (i + 1);
            Arch t = xs.get(i);
            xs.set(i, xs.get(j));
            xs.set(j, t);
        }
    }

    private static long hash64(String s) {
        long h = 0xCBF29CE484222325L;
        if (s != null) {
            for (int i = 0; i < s.length(); i++) {
                h ^= s.charAt(i) & 0xFFL;
                h *= 0x100000001B3L;
            }
        }
        return h;
    }

    /**
     * SplitMix64 finalizer shared with the runtime codec and tests.
     */
    public static long mix(long z) {
        z += 0x9E3779B97F4A7C15L;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }
}
