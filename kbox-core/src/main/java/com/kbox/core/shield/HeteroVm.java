package com.kbox.core.shield;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * HeteroVm &mdash; kboXShield heterogeneous VM architecture planner.
 *
 * <p>The native PE runtime embedded in kboXShield currently ships two proven
 * machine backends: Family A (stack) and Family B (register), wrapped by the
 * Meta VM.  This class adds seven build-time architecture frontends above those
 * backends so different functions no longer share one bytecode shape:</p>
 *
 * <pre>
 *   A stack        -> A/stack backend
 *   B register     -> B/register backend
 *   C dataflow     -> dependency-scheduled packets -> B/register backend
 *   D control-flow -> encoded block-state dispatcher  -> A/B backend
 *   E token        -> operand-token decoding chains   -> A/B backend
 *   F hybrid       -> dataflow + token + dispatcher   -> A/B backend
 *   G meta         -> register inner image + per-VM Meta interpreter
 * </pre>
 *
 * <p>Every VM image receives a deterministic architecture profile stamped into
 * unused high bits of {@code VmImageHeader.flags}.  The runtime engines mask
 * the low 8 bits for the physical family, so the profile is safe metadata and
 * can be audited without changing execution semantics.</p>
 *
 * <p>Selection is deterministic for a fixed build seed and changes across
 * builds when {@code dynamicVm} is enabled.  This is a build-time architecture
 * mutation; native runtime state migration between two machine models is not
 * claimed by this class.</p>
 */
public final class HeteroVm {

    private HeteroVm() {
    }

    public static final int ARCH_COUNT = 7;

    /** Camouflage role ids stored in flags bits 12..15. */
    public static final String[] CAMOUFLAGE_ROLES = {
            "business-logic",
            "data-processor",
            "state-manager",
            "scheduler",
            "token-codec",
            "hybrid-component",
            "runtime-helper"
    };

    private static final int FLAG_FAMILY_MASK = 0xFF;
    private static final int FLAG_ARCH_SHIFT = 8;
    private static final int FLAG_CAMO_SHIFT = 12;
    private static final int FLAG_BACKEND_SHIFT = 16;
    private static final int FLAG_DISPATCH_SHIFT = 17;
    private static final int FLAG_COUPLING_SHIFT = 18;
    private static final int FLAG_SALT_SHIFT = 20;
    private static final int FLAG_ARCH_MASK = 0xF;
    private static final int FLAG_CAMO_MASK = 0xF;
    private static final int FLAG_SALT_MASK = 0xF;

    /** Seven heterogeneous execution models (VM-A .. VM-G). */
    public enum Arch {
        STACK(1, "A", "stack", "stack-based", 0, 0),
        REGISTER(2, "B", "register", "register-based", 1, 2),
        DATAFLOW(3, "C", "dataflow", "dataflow-based", 1, 1),
        CONTROL_FLOW(4, "D", "controlflow", "control-flow-based", 0, 3),
        TOKEN(5, "E", "token", "token-based", 0, 4),
        HYBRID(6, "F", "hybrid", "hybrid", 1, 5),
        META(7, "G", "meta", "meta-interpreter", 1, 6);

        public final int id;
        public final String key;
        public final String cliName;
        public final String model;
        public final int preferredBackend;
        public final int canonicalCamouflage;

        Arch(int id, String key, String cliName, String model,
             int preferredBackend, int canonicalCamouflage) {
            this.id = id;
            this.key = key;
            this.cliName = cliName;
            this.model = model;
            this.preferredBackend = preferredBackend;
            this.canonicalCamouflage = canonicalCamouflage;
        }

        public String backendName() {
            return preferredBackend == 0 ? "A/stack" : "B/register";
        }
    }

    /** Per-function build plan: architecture, backend, camouflage and chain. */
    public static final class Plan {
        public Arch arch;
        public int backend;            // 0 = A/stack, 1 = B/register
        public int dispatch;           // VmIsa.DISPATCH_*
        public int camouflageId;
        public String camouflageRole = "";
        public String chain = "";

        public String backendName() {
            return backend == 0 ? "A/stack" : "B/register";
        }

        public String shortDesc() {
            return arch.key + "/" + arch.model
                    + "->" + backendName()
                    + "/" + camouflageRole;
        }
    }

    /** Return the canonical architecture for a one-based profile id. */
    public static Arch byId(int id) {
        for (Arch a : Arch.values()) {
            if (a.id == id) return a;
        }
        return Arch.STACK;
    }

    /**
     * Validate an architecture selection expression.
     * Accepted forms: {@code auto}, {@code all}, comma/plus-separated ids
     * ({@code a,c,e}), CLI names ({@code stack,dataflow}) or mixed forms.
     */
    public static void validateSpec(String spec) {
        if (spec == null || spec.trim().isEmpty()) return;
        String t = spec.trim().toLowerCase(Locale.ROOT);
        if ("auto".equals(t) || "all".equals(t)) return;
        resolveExplicit(t);
    }

    /** Parse an explicit architecture list; throws on unknown tokens. */
    public static List<Arch> resolveExplicit(String spec) {
        List<Arch> out = new ArrayList<Arch>();
        Set<Arch> seen = EnumSet.noneOf(Arch.class);
        String[] parts = spec.trim().toLowerCase(Locale.ROOT).split("[,+\\s]+");
        for (String raw : parts) {
            String p = raw.trim();
            if (p.isEmpty()) continue;
            Arch a = tokenToArch(p);
            if (a == null) {
                throw new IllegalArgumentException("unknown VM architecture: " + raw);
            }
            if (seen.add(a)) out.add(a);
        }
        if (out.isEmpty()) {
            throw new IllegalArgumentException("empty VM architecture selection");
        }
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

    /**
     * Resolve the architecture set enabled for one build.
     *
     * <p>{@code auto} selects a seed-dependent subset of 4..7 architectures so
     * consecutive builds do not share the same set.  {@code all} enables all
     * seven.  Explicit lists are honoured verbatim and their order is shuffled
     * only when {@code dynamicVm} is enabled.</p>
     */
    public static List<Arch> enabledForBuild(ShieldOptions opts, long buildSeed) {
        String spec = opts == null || opts.vmArchitectures == null
                ? "auto" : opts.vmArchitectures.trim();
        boolean dynamic = opts == null || opts.dynamicVm;
        long seed = dynamic ? buildSeed : 0x4B424F58L;
        List<Arch> all = new ArrayList<Arch>();
        Collections.addAll(all, Arch.values());

        String low = spec.toLowerCase(Locale.ROOT);
        if ("all".equals(low)) {
            if (dynamic) shuffle(all, seed ^ 0x41L);
            return all;
        }
        if (!"auto".equals(low)) {
            List<Arch> chosen = resolveExplicit(spec);
            if (dynamic) shuffle(chosen, seed ^ 0x42L);
            return chosen;
        }

        // auto: deterministic shuffle and take 4..7 architectures.
        shuffle(all, seed ^ 0x43L);
        int take = 4 + (int) ((SroxSemantics.mix(seed ^ 0xA5A5F00DL) >>> 33) & 3L);
        if (take > all.size()) take = all.size();
        return new ArrayList<Arch>(all.subList(0, take));
    }

    /**
     * Pick the architecture for one function/candidate.
     *
     * <p>Candidate zero uses feature affinity plus a seeded tie-breaker to
     * choose the function's primary architecture.  Later SROX rounds rotate
     * through the enabled set so the search explores alternative models.</p>
     */
    public static Arch pickArch(List<Arch> enabled, Ir.IrFunc fn, int funcRva,
                                long buildSeed, int round) {
        if (enabled == null || enabled.isEmpty()) return Arch.STACK;
        if (enabled.size() == 1) return enabled.get(0);

        int primary = 0;
        if (round <= 0) {
            int best = Integer.MIN_VALUE;
            for (int i = 0; i < enabled.size(); ++i) {
                Arch a = enabled.get(i);
                long h = SroxSemantics.mix(buildSeed ^ ((long) funcRva << 17)
                        ^ ((long) a.id * 0x9E3779B97F4A7C15L));
                int score = affinity(a, fn) * 16 + (int) ((h >>> 32) & 15L);
                if (score > best) {
                    best = score;
                    primary = i;
                }
            }
            return enabled.get(primary);
        }
        int base = primaryIndex(enabled, fn, funcRva, buildSeed);
        return enabled.get((base + round) % enabled.size());
    }

    private static int primaryIndex(List<Arch> enabled, Ir.IrFunc fn,
                                    int funcRva, long buildSeed) {
        int best = Integer.MIN_VALUE;
        int idx = 0;
        for (int i = 0; i < enabled.size(); ++i) {
            Arch a = enabled.get(i);
            long h = SroxSemantics.mix(buildSeed ^ ((long) funcRva << 17)
                    ^ ((long) a.id * 0x9E3779B97F4A7C15L));
            int score = affinity(a, fn) * 16 + (int) ((h >>> 32) & 15L);
            if (score > best) {
                best = score;
                idx = i;
            }
        }
        return idx;
    }

    /** Build a plan for a chosen architecture and candidate seed. */
    public static Plan plan(Arch arch, ShieldOptions opts, long candidateSeed,
                            int round) {
        if (arch == null) arch = Arch.STACK;
        int camoLevel = opts == null ? 1 : Math.max(0, Math.min(2, opts.vmCamouflage));
        int coupling = opts == null ? 1 : Math.max(0, Math.min(2, opts.vmStateCoupling));
        long h = SroxSemantics.mix(candidateSeed ^ ((long) arch.id * 0xD6E8FEB86659FD93L)
                ^ ((long) round * 0x94D049BB133111EBL));

        Plan p = new Plan();
        p.arch = arch;
        int backend = arch.preferredBackend;
        if (arch == Arch.CONTROL_FLOW || arch == Arch.TOKEN || arch == Arch.HYBRID) {
            backend = (int) ((h >>> 27) & 1L);
        }
        p.backend = backend;
        p.dispatch = arch == Arch.CONTROL_FLOW
                ? VmIsa.DISPATCH_SWITCH
                : (((h >>> 31) & 1L) != 0 ? VmIsa.DISPATCH_SWITCH : VmIsa.DISPATCH_TABLE);
        if (camoLevel <= 0) {
            p.camouflageId = arch.canonicalCamouflage;
        } else {
            int pick = (int) ((h >>> 40) & 0x7FFFFFFFL) % CAMOUFLAGE_ROLES.length;
            if (camoLevel == 1) {
                p.camouflageId = (arch.canonicalCamouflage + pick) % CAMOUFLAGE_ROLES.length;
            } else {
                p.camouflageId = pick;
            }
        }
        p.camouflageRole = CAMOUFLAGE_ROLES[p.camouflageId];
        p.chain = arch.key + "/" + arch.model + ">" + p.backendName() + ">G/meta"
                + (coupling > 0 ? "+couple" : "");
        return p;
    }

    /** Stable default plan used by the built-in self-check image / fallbacks. */
    public static Plan defaultPlan(ShieldOptions opts, long seed) {
        Plan p = plan(Arch.STACK, opts, seed, 0);
        p.backend = 0;
        p.dispatch = VmIsa.DISPATCH_TABLE;
        p.chain = "A/stack>A/stack>G/meta";
        return p;
    }

    /** Derive the cross-layer coupling token bound into header.flags/key. */
    public static int couplingToken(long buildSeed, int funcRva, int archId,
                                    int metaSeed) {
        long z = buildSeed
                ^ ((long) funcRva * 0x9E3779B97F4A7C15L)
                ^ ((long) archId * 0xD6E8FEB86659FD93L)
                ^ ((long) metaSeed * 0xBF58476D1CE4E5B9L);
        int v = (int) SroxSemantics.mix(z);
        return v == 0 ? 0x4B42584D : v;
    }

    /**
     * Stamp architecture, camouflage, backend and profile salt into the unused
     * high bits of {@code VmImageHeader.flags}.  Low 8 family bits are kept
     * unchanged for the native A/B/Meta engines.
     */
    public static void stampHeader(byte[] image, Plan p, int couplingLevel,
                                   long seed) {
        if (image == null || image.length < VmIsa.IH_RESERVED) return;
        int flags = Bin.i32(image, VmIsa.IH_FLAGS);
        flags &= FLAG_FAMILY_MASK;
        flags |= (p.arch.id & FLAG_ARCH_MASK) << FLAG_ARCH_SHIFT;
        flags |= (p.camouflageId & FLAG_CAMO_MASK) << FLAG_CAMO_SHIFT;
        flags |= (p.backend & 1) << FLAG_BACKEND_SHIFT;
        flags |= (p.dispatch & 1) << FLAG_DISPATCH_SHIFT;
        flags |= (Math.max(0, Math.min(3, couplingLevel)) & 3) << FLAG_COUPLING_SHIFT;
        int salt = (int) ((SroxSemantics.mix(seed ^ 0x53414C54L) >>> 40) & FLAG_SALT_MASK);
        flags |= salt << FLAG_SALT_SHIFT;
        Bin.w32(image, VmIsa.IH_FLAGS, flags);
    }

    public static Arch archOfImage(byte[] image) {
        if (image == null || image.length < VmIsa.IH_FLAGS + 4) return Arch.STACK;
        int flags = Bin.i32(image, VmIsa.IH_FLAGS);
        int id = (flags >>> FLAG_ARCH_SHIFT) & FLAG_ARCH_MASK;
        return byId(id);
    }

    public static int camouflageOfImage(byte[] image) {
        if (image == null || image.length < VmIsa.IH_FLAGS + 4) return 0;
        int flags = Bin.i32(image, VmIsa.IH_FLAGS);
        int id = (flags >>> FLAG_CAMO_SHIFT) & FLAG_CAMO_MASK;
        return id < CAMOUFLAGE_ROLES.length ? id : 0;
    }

    public static String histogram(int[] counts) {
        StringBuilder sb = new StringBuilder();
        for (Arch a : Arch.values()) {
            if (sb.length() > 0) sb.append(',');
            int n = counts != null && a.id - 1 < counts.length ? counts[a.id - 1] : 0;
            sb.append(a.key).append('=').append(n);
        }
        return sb.toString();
    }

    private static int affinity(Arch a, Ir.IrFunc fn) {
        if (fn == null) return 0;
        int n = fn.insns.size();
        int branches = 0;
        int constants = 0;
        int memory = 0;
        int nativeOps = 0;
        for (Ir.IrInsn in : fn.insns) {
            if (in.op == Ir.IR_JMP || in.op == Ir.IR_JCC) ++branches;
            if (in.op == Ir.IR_MOVI || in.op == Ir.IR_LEA) ++constants;
            if (in.op == Ir.IR_LD || in.op == Ir.IR_ST) ++memory;
            if (in.op == Ir.IR_NATIVE) ++nativeOps;
        }
        int score = 0;
        switch (a) {
            case STACK:
                if (memory > 0) score += 4;
                if (nativeOps > 0) score += 3;
                if (n > 160) score += 2;
                break;
            case REGISTER:
                if (n < 32) score += 2;
                if (memory == 0) score += 1;
                break;
            case DATAFLOW:
                if (branches > 2) score += 3;
                if (memory == 0 && constants >= 3) score += 2;
                break;
            case CONTROL_FLOW:
                if (branches >= 2) score += 4;
                if (n > 64) score += 1;
                if (nativeOps > 0) score += 2;
                break;
            case TOKEN:
                if (constants >= 3) score += 4;
                if (memory == 0) score += 1;
                break;
            case HYBRID:
                if (branches > 0 && constants > 0) score += 3;
                if (memory > 0) score += 2;
                break;
            case META:
                if (n >= 16 && n <= 140) score += 2;
                if (memory == 0) score += 2;
                break;
            default:
                break;
        }
        return score;
    }

    private static void shuffle(List<Arch> xs, long seed) {
        long st = SroxSemantics.mix(seed | 1L);
        for (int i = xs.size() - 1; i > 0; --i) {
            st = SroxSemantics.mix(st + 0x9E3779B97F4A7C15L);
            int j = (int) ((st >>> 32) & 0x7FFFFFFFL) % (i + 1);
            Arch t = xs.get(i);
            xs.set(i, xs.get(j));
            xs.set(j, t);
        }
    }
}
