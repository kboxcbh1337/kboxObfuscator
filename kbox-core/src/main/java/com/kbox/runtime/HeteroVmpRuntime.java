package com.kbox.runtime;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.lang.invoke.MethodHandles;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Runtime shell for heterogeneous Java VMP architectures A..G.
 *
 * <p>JVM opcode semantics are executed by the hardened V1 (legacy stack),
 * V2 (fixed-record stack) or V3 (register) interpreters.  This shell owns the
 * additional heterogeneous representation/state layer: VM-A LIFO stack frames,
 * VM-B rotated register words, VM-C token + dataflow packets, VM-D token +
 * control-flow block chains, VM-E token spans, VM-F seeded hybrid layers and
 * VM-G nested Meta decode programs.</p>
 */
public final class HeteroVmpRuntime {

    private HeteroVmpRuntime() {}

    public static final int VERSION = 1;
    public static final int ARCH_STACK = 1;
    public static final int ARCH_REGISTER = 2;
    public static final int ARCH_DATAFLOW = 3;
    public static final int ARCH_CONTROL_FLOW = 4;
    public static final int ARCH_TOKEN = 5;
    public static final int ARCH_HYBRID = 6;
    public static final int ARCH_META = 7;

    private static final int BACKEND_V1 = 1;
    private static final int BACKEND_V2 = 2;
    private static final int BACKEND_V3 = 3;

    /** Build-time prepared representation consumed by the injector. */
    public static final class Prepared {
        public final byte[] envelope;
        public final String plan;

        Prepared(byte[] envelope, String plan) {
            this.envelope = envelope;
            this.plan = plan;
        }
    }

    /** Mutable per-method runtime state constructed from injected static fields. */
    public static final class HeteroMethod {
        final int magic;
        final int seed;
        final int role;
        final int backendKind;
        final boolean independent;
        final boolean dynamicMutation;
        final int couplingDepth;
        final int[] schedule;
        final int[] edgeFrom;
        final int[] edgeTo;

        volatile byte[] envelope;
        volatile int[] tokens;
        volatile int epoch;
        volatile int modeCursor;
        volatile int stateDigest;

        volatile Class<?> ownerClass;
        volatile String ownerInternalName;
        volatile MethodHandles.Lookup ownerLookup;
        volatile String methodName;
        volatile String methodDesc;

        public HeteroMethod(byte[] envelope, String plan) {
            if (envelope == null) throw new NullPointerException("envelope");
            if (plan == null) throw new NullPointerException("plan");
            String[] parts = plan.split("\\|", -1);
            if (parts.length < 10 || (!"KH1".equals(parts[0]) && !"KH2".equals(parts[0]))) {
                throw new IllegalArgumentException("invalid hetero VMP plan");
            }
            int arch = parseIntField(parts[1], 'A');
            this.role = parseIntField(parts[2], 'R');
            this.backendKind = parseIntField(parts[3], 'B');
            this.seed = parseIntField(parts[4], 'S');
            this.dynamicMutation = parseIntField(parts[5], 'D') != 0;
            this.couplingDepth = parseIntField(parts[6], 'C');
            this.schedule = parseIntList(parts[7], 'Q');
            this.tokens = parseIntList(parts[8], 'T');
            int[] edges = parseEdges(parts[9]);
            int n = edges.length / 2;
            this.edgeFrom = new int[n];
            this.edgeTo = new int[n];
            for (int i = 0; i < n; ++i) {
                edgeFrom[i] = edges[i * 2];
                edgeTo[i] = edges[i * 2 + 1];
            }
            if (schedule.length == 0 || schedule[0] != arch) {
                throw new IllegalArgumentException("hetero schedule/arch mismatch");
            }
            if (tokens.length != 7) throw new IllegalArgumentException("hetero state token count must be 7");
            this.independent = "KH2".equals(parts[0]);
            if (independent ? backendKind != 0
                    : (backendKind < 1 || backendKind > 3)) {
                throw new IllegalArgumentException("backend kind");
            }
            this.magic = magicOf(seed);
            this.envelope = envelope.clone();
            this.modeCursor = 0;
            this.epoch = 0;
            this.stateDigest = stateDigest(seed, epoch, modeCursor, tokens, edgeFrom, edgeTo);
        }
    }

    /** Bind owner class/name/lookup and return the same method object. */
    public static HeteroMethod bindOwner(HeteroMethod m, Class<?> owner,
                                         String internalName, MethodHandles.Lookup lookup) {
        if (m == null || owner == null) throw new NullPointerException("method/owner");
        m.ownerClass = owner;
        m.ownerInternalName = internalName;
        m.ownerLookup = lookup;
        return m;
    }

    /** Bind owner metadata and publish this method to the cross-VM link registry. */
    public static HeteroMethod bindOwner(HeteroMethod m, Class<?> owner,
                                         String internalName, MethodHandles.Lookup lookup,
                                         String methodName, String methodDesc) {
        bindOwner(m, owner, internalName, lookup);
        if (methodName == null || methodName.isEmpty()
                || methodDesc == null || methodDesc.isEmpty()) {
            throw new IllegalArgumentException("hetero link metadata");
        }
        VmLinkRegistry.register(internalName, methodName, methodDesc, m);
        return m;
    }

    public static Object executeBusiness(HeteroMethod m, Object instance, Object[] args) throws Throwable {
        return executeCore(m, instance, args);
    }

    public static Object executeData(HeteroMethod m, Object instance, Object[] args) throws Throwable {
        return executeCore(m, instance, args);
    }

    public static Object executeState(HeteroMethod m, Object instance, Object[] args) throws Throwable {
        return executeCore(m, instance, args);
    }

    public static Object executeScheduler(HeteroMethod m, Object instance, Object[] args) throws Throwable {
        return executeCore(m, instance, args);
    }

    public static Object executeToken(HeteroMethod m, Object instance, Object[] args) throws Throwable {
        return executeCore(m, instance, args);
    }

    public static Object executeHybrid(HeteroMethod m, Object instance, Object[] args) throws Throwable {
        return executeCore(m, instance, args);
    }

    public static Object executeHelper(HeteroMethod m, Object instance, Object[] args) throws Throwable {
        return executeCore(m, instance, args);
    }

    /** Current runtime state epoch (for reports/tests; does not decode the envelope). */
    public static int runtimeEpoch(HeteroMethod m) { return m == null ? -1 : m.epoch; }

    /** Current runtime architecture mode (1..7). */
    public static int runtimeMode(HeteroMethod m) {
        return m == null || m.schedule.length == 0 ? 0
                : m.schedule[m.modeCursor % m.schedule.length];
    }

    /** Decode and validate the current representation without advancing runtime state. */
    public static byte[] materialize(HeteroMethod m) {
        if (m == null) throw new NullPointerException("method");
        synchronized (m) {
            validateState(m);
            int mode = m.schedule[m.modeCursor % m.schedule.length];
            return decodeEnvelope(m, m.envelope, mode);
        }
    }

    private static Object executeCore(HeteroMethod m, Object instance, Object[] args) throws Throwable {
        if (m == null) throw new NullPointerException("method");
        byte[] canonical;
        int executedMode;
        synchronized (m) {
            validateState(m);
            executedMode = m.schedule[m.modeCursor % m.schedule.length];
            canonical = decodeEnvelope(m, m.envelope, executedMode);
            advanceState(m);
            int nextMode = m.schedule[m.modeCursor % m.schedule.length];
            m.envelope = encodeEnvelope(m, nextMode, canonical);
        }
        if (m.independent) {
            return executeIndependent(canonical, executedMode, m, instance, args);
        }
        BackendBundle b = unpackBackend(canonical);
        return executeBackend(b, m, instance, args);
    }

    /** Execute a virtualized callee and couple caller/callee cross-layer state. */
    public static Object executeLinked(HeteroMethod target, HeteroMethod caller,
                                       Object instance, Object[] args) throws Throwable {
        if (target == null) throw new NullPointerException("target");
        Object result = executeCore(target, instance, args);
        if (caller != null) coupleAfterLink(caller, target);
        return result;
    }

    private static void coupleAfterLink(HeteroMethod caller, HeteroMethod target) {
        int callerSeed = caller.seed;
        int targetSeed = target.seed;
        int callerToken = caller.tokens != null && caller.tokens.length == 7
                ? caller.tokens[Math.max(0, caller.role % 7)] : callerSeed;
        int targetToken = target.tokens != null && target.tokens.length == 7
                ? target.tokens[Math.max(0, target.role % 7)] : targetSeed;
        coupleOne(caller, targetToken, targetSeed ^ 0x4C494E4B);
        if (caller != target) coupleOne(target, callerToken, callerSeed ^ 0x4C494E4C);
    }

    private static void coupleOne(HeteroMethod m, int peerToken, int domain) {
        synchronized (m) {
            validateState(m);
            int mode = m.schedule[m.modeCursor % m.schedule.length];
            byte[] canonical = decodeEnvelope(m, m.envelope, mode);
            m.epoch = m.epoch + 1;
            int[] t = m.tokens.clone();
            int slot = Math.max(0, Math.min(6, m.role));
            t[slot] = (int) mix((long) t[slot] ^ (long) peerToken ^ (long) m.seed
                    ^ (long) m.epoch ^ (long) domain);
            for (int i = 0; i < m.edgeFrom.length; ++i) {
                int from = m.edgeFrom[i];
                int to = m.edgeTo[i];
                t[to] = (int) mix((long) t[to] ^ (long) t[from] ^ m.seed
                        ^ m.epoch ^ ((long) (i + 1) * 0xD6E8FEB86659FD93L));
            }
            m.tokens = t;
            m.stateDigest = stateDigest(m.seed, m.epoch, m.modeCursor, t,
                    m.edgeFrom, m.edgeTo);
            m.envelope = encodeEnvelope(m, mode, canonical);
        }
    }

    public static Prepared prepare(byte[] canonical, int archId, int role,
                                   int backendKind, int seed, boolean dynamicMutation,
                                   int couplingDepth, int[] schedule) {
        return prepareCore(false, canonical, archId, role, backendKind, seed,
                dynamicMutation, couplingDepth, schedule);
    }

    /** Build the KH2 state shell for seven independent encrypted VM images. */
    public static Prepared prepareIndependent(byte[] canonicalBundle, int archId, int role,
                                              int seed, boolean dynamicMutation,
                                              int couplingDepth, int[] schedule) {
        return prepareCore(true, canonicalBundle, archId, role, 0, seed,
                dynamicMutation, couplingDepth, schedule);
    }

    private static Prepared prepareCore(boolean independent, byte[] canonical,
                                        int archId, int role, int backendKind,
                                        int seed, boolean dynamicMutation,
                                        int couplingDepth, int[] schedule) {
        if (canonical == null) throw new NullPointerException("canonical");
        if (archId < 1 || archId > 7) throw new IllegalArgumentException("arch id");
        if (independent ? backendKind != 0 : (backendKind < 1 || backendKind > 3)) {
            throw new IllegalArgumentException("backend kind");
        }
        int[] sched = schedule == null || schedule.length == 0
                ? new int[] { archId } : schedule.clone();
        if (sched[0] != archId) throw new IllegalArgumentException("schedule must start with primary arch");
        int[] edges = edgesFor(couplingDepth);
        int[] tokens = initialTokens(seed, edges);
        int[] from = edgeFrom(edges);
        int[] to = edgeTo(edges);
        int digest = stateDigest(seed, 0, 0, tokens, from, to);
        String plan = planString(independent ? "KH2" : "KH1", archId, role, backendKind,
                seed, dynamicMutation, couplingDepth, sched, tokens, edges);
        int magic = magicOf(seed);
        EnvelopeParams p = new EnvelopeParams(magic, seed, archId, 0, tokens, from, to, digest);
        return new Prepared(encodeWith(p, canonical), plan);
    }

    private static String planString(String family, int arch, int role, int backendKind, int seed,
                                     boolean dynamic, int coupling, int[] schedule,
                                     int[] tokens, int[] edges) {
        StringBuilder sb = new StringBuilder(family);
        sb.append("|A").append(arch)
          .append("|R").append(role)
          .append("|B").append(backendKind)
          .append("|S").append(seed)
          .append("|D").append(dynamic ? 1 : 0)
          .append("|C").append(coupling)
          .append("|Q").append(csv(schedule))
          .append("|T").append(csv(tokens))
          .append("|E");
        for (int i = 0; i < edges.length; i += 2) {
            if (i > 0) sb.append(',');
            sb.append(edges[i]).append('>').append(edges[i + 1]);
        }
        return sb.toString();
    }

    private static String csv(int[] a) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < a.length; ++i) {
            if (i > 0) sb.append(',');
            sb.append(a[i]);
        }
        return sb.toString();
    }

    private static int[] edgeFrom(int[] packed) {
        int[] out = new int[packed.length / 2];
        for (int i = 0; i < out.length; ++i) out[i] = packed[i * 2];
        return out;
    }

    private static int[] edgeTo(int[] packed) {
        int[] out = new int[packed.length / 2];
        for (int i = 0; i < out.length; ++i) out[i] = packed[i * 2 + 1];
        return out;
    }

    private static int[] edgesFor(int couplingDepth) {
        int depth = Math.max(0, Math.min(2, couplingDepth));
        if (depth == 0) return new int[0];
        if (depth == 1) return new int[] { 0, 2, 2, 1, 1, 3, 0, 4 };
        return new int[] { 0, 2, 2, 1, 1, 3, 0, 4, 2, 4, 4, 5, 5, 6 };
    }

    private static int[] initialTokens(int seed, int[] edges) {
        int[] t = new int[7];
        for (int i = 0; i < 7; ++i) {
            t[i] = (int) mix(seed ^ ((long) (i + 1) * 0x9E3779B97F4A7C15L));
        }
        for (int e = 0; e < edges.length; e += 2) {
            int from = edges[e];
            int to = edges[e + 1];
            t[to] = (int) mix((long) t[to] ^ (long) t[from] ^ seed
                    ^ ((long) (e + 1) * 0xD6E8FEB86659FD93L));
        }
        return t;
    }

    private static void validateState(HeteroMethod m) {
        if (m.tokens == null || m.tokens.length != 7) {
            throw new IllegalStateException("hetero state token vector missing");
        }
        int d = stateDigest(m.seed, m.epoch, m.modeCursor, m.tokens,
                m.edgeFrom, m.edgeTo);
        if (d != m.stateDigest) {
            throw new IllegalStateException("hetero cross-layer state coupling mismatch");
        }
    }

    private static int stateDigest(int seed, int epoch, int cursor,
                                   int[] tokens, int[] edgeFrom, int[] edgeTo) {
        long h = mix(seed ^ ((long) epoch << 32) ^ cursor ^ 0x5354415445L);
        if (tokens != null) {
            for (int i = 0; i < tokens.length; ++i) {
                h = mix(h ^ (tokens[i] & 0xFFFFFFFFL) ^ ((long) i << 40));
            }
        }
        if (edgeFrom != null && edgeTo != null) {
            int n = Math.min(edgeFrom.length, edgeTo.length);
            for (int i = 0; i < n; ++i) {
                h = mix(h ^ ((long) edgeFrom[i] << 32) ^ (edgeTo[i] & 0xFFFFFFFFL));
            }
        }
        return (int) (h ^ (h >>> 32));
    }

    private static void advanceState(HeteroMethod m) {
        if (m.dynamicMutation) {
            m.modeCursor = (m.modeCursor + 1) % m.schedule.length;
        }
        m.epoch = m.epoch + 1;
        int[] t = m.tokens.clone();
        t[0] = (int) mix((long) t[0] ^ m.seed ^ m.epoch ^ 0x524F4F54L);
        for (int i = 0; i < m.edgeFrom.length; ++i) {
            int from = m.edgeFrom[i];
            int to = m.edgeTo[i];
            t[to] = (int) mix((long) t[to] ^ (long) t[from] ^ m.seed
                    ^ m.epoch ^ ((long) (i + 1) * 0x94D049BB133111EBL));
        }
        m.tokens = t;
        m.stateDigest = stateDigest(m.seed, m.epoch, m.modeCursor, t,
                m.edgeFrom, m.edgeTo);
    }

    private static final class EnvelopeParams {
        final int magic, seed, mode, epoch, digest;
        final int[] tokens, edgeFrom, edgeTo;

        EnvelopeParams(int magic, int seed, int mode, int epoch,
                       int[] tokens, int[] edgeFrom, int[] edgeTo, int digest) {
            this.magic = magic; this.seed = seed; this.mode = mode; this.epoch = epoch;
            this.tokens = tokens; this.edgeFrom = edgeFrom; this.edgeTo = edgeTo;
            this.digest = digest;
        }
    }

    private static byte[] encodeEnvelope(HeteroMethod m, int mode, byte[] canonical) {
        if (mode < 1 || mode > 7) throw new IllegalStateException("hetero mode out of range");
        EnvelopeParams p = new EnvelopeParams(m.magic, m.seed, mode, m.epoch,
                m.tokens, m.edgeFrom, m.edgeTo, m.stateDigest);
        return encodeWith(p, canonical);
    }

    private static byte[] encodeWith(EnvelopeParams p, byte[] canonical) {
        try {
            int[] layers = layersFor(p.mode, p.seed);
            byte[] cur = canonical;
            for (int i = 0; i < layers.length; ++i) {
                int token = tokenFor(layers[i], p.tokens);
                cur = wrapLayer(layers[i], cur, p.seed, token, p.epoch, i);
            }
            ByteArrayOutputStream bo = new ByteArrayOutputStream(cur.length + 24);
            DataOutputStream d = new DataOutputStream(bo);
            d.writeInt(p.magic);
            d.writeInt(p.mode);
            d.writeInt(p.epoch);
            d.writeInt(p.digest);
            d.writeInt(cur.length);
            d.write(cur);
            d.flush();
            return bo.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("hetero envelope encode failed", e);
        }
    }

    private static byte[] decodeEnvelope(HeteroMethod m, byte[] envelope, int expectedMode) {
        if (envelope == null || envelope.length < 24) {
            throw new IllegalStateException("hetero envelope truncated");
        }
        try {
            DataInputStream di = new DataInputStream(new ByteArrayInputStream(envelope));
            int magic = di.readInt();
            if (magic != m.magic) throw new IllegalStateException("hetero envelope magic mismatch");
            int mode = di.readInt();
            if (mode != expectedMode) throw new IllegalStateException("hetero mode/state mismatch");
            int epoch = di.readInt();
            if (epoch != m.epoch) throw new IllegalStateException("hetero epoch mismatch");
            int digest = di.readInt();
            if (digest != m.stateDigest
                    || digest != stateDigest(m.seed, m.epoch, m.modeCursor, m.tokens,
                    m.edgeFrom, m.edgeTo)) {
                throw new IllegalStateException("hetero envelope state digest mismatch");
            }
            int len = di.readInt();
            if (len < 0 || len != di.available()) {
                throw new IllegalStateException("hetero envelope length mismatch");
            }
            byte[] cur = new byte[len];
            di.readFully(cur);
            int[] layers = layersFor(mode, m.seed);
            for (int i = layers.length - 1; i >= 0; --i) {
                int token = tokenFor(layers[i], m.tokens);
                cur = unwrapLayer(layers[i], cur, m.seed, token, m.epoch, i);
            }
            return cur;
        } catch (EOFException e) {
            throw new IllegalStateException("hetero envelope truncated", e);
        } catch (IOException e) {
            throw new IllegalStateException("hetero envelope decode failed", e);
        }
    }

    private static int[] layersFor(int mode, int seed) {
        switch (mode) {
            case ARCH_STACK: return new int[] { 1 };
            case ARCH_REGISTER: return new int[] { 2 };
            case ARCH_DATAFLOW: return new int[] { 5, 3 };
            case ARCH_CONTROL_FLOW: return new int[] { 5, 4 };
            case ARCH_TOKEN: return new int[] { 5 };
            case ARCH_META: return new int[] { 7 };
            case ARCH_HYBRID: {
                int[] pool = new int[] { 1, 2, 3, 4, 5 };
                shuffleInts(pool, mix(seed ^ 0x48594252L));
                int take = 3 + (int) ((mix(seed ^ 0x48594253L) >>> 32) & 1L);
                return Arrays.copyOf(pool, take);
            }
            default: return new int[] { 5 };
        }
    }

    private static int tokenFor(int layer, int[] tokens) {
        int idx = Math.max(0, Math.min(6, layer - 1));
        return tokens == null || tokens.length == 0 ? 0 : tokens[idx];
    }

    private static int layerTag(int seed, int token, int epoch, int stage, int layer) {
        return (int) mix((long) seed ^ (token & 0xFFFFFFFFL)
                ^ ((long) epoch << 32) ^ ((long) stage << 16)
                ^ ((long) layer * 0x9E3779B97F4A7C15L));
    }

    private static byte[] wrapLayer(int layer, byte[] in, int seed, int token,
                                    int epoch, int stage) {
        try {
            byte[] body = encodeLayerBody(layer, in, seed, token, epoch, stage);
            ByteArrayOutputStream bo = new ByteArrayOutputStream(body.length + 12);
            DataOutputStream d = new DataOutputStream(bo);
            d.writeInt(layerTag(seed, token, epoch, stage, layer));
            d.writeInt(in.length);
            d.writeInt(body.length);
            d.write(body);
            d.flush();
            return bo.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("hetero layer wrap failed", e);
        }
    }

    private static byte[] unwrapLayer(int layer, byte[] wrapped, int seed, int token,
                                      int epoch, int stage) {
        try {
            DataInputStream di = new DataInputStream(new ByteArrayInputStream(wrapped));
            int tag = di.readInt();
            if (tag != layerTag(seed, token, epoch, stage, layer)) {
                throw new IllegalStateException("hetero layer tag mismatch: " + layer);
            }
            int outLen = di.readInt();
            int bodyLen = di.readInt();
            if (outLen < 0 || bodyLen < 0 || bodyLen != di.available()) {
                throw new IllegalStateException("hetero layer length mismatch: " + layer);
            }
            byte[] body = new byte[bodyLen];
            di.readFully(body);
            return decodeLayerBody(layer, body, outLen, seed, token, epoch, stage);
        } catch (EOFException e) {
            throw new IllegalStateException("hetero layer truncated: " + layer, e);
        } catch (IOException e) {
            throw new IllegalStateException("hetero layer unwrap failed: " + layer, e);
        }
    }

    private static byte[] encodeLayerBody(int layer, byte[] in, int seed, int token,
                                          int epoch, int stage) throws IOException {
        switch (layer) {
            case 1: return encodeStack(in, seed, token, epoch, stage);
            case 2: return encodeRegister(in, seed, token, epoch, stage);
            case 3: return encodeDataflow(in, seed, token, epoch);
            case 4: return encodeControlFlow(in, seed, token, epoch);
            case 5: return encodeTokenSpans(in, seed, token, epoch);
            case 7: return encodeMeta(in, seed, token, epoch, stage);
            default: throw new IllegalStateException("unknown hetero layer " + layer);
        }
    }

    private static byte[] decodeLayerBody(int layer, byte[] body, int outLen,
                                          int seed, int token, int epoch, int stage) throws IOException {
        switch (layer) {
            case 1: return decodeStack(body, outLen, seed, token, epoch, stage);
            case 2: return decodeRegister(body, outLen, seed, token, epoch, stage);
            case 3: return decodeDataflow(body, outLen, seed, token, epoch);
            case 4: return decodeControlFlow(body, outLen, seed, token, epoch);
            case 5: return decodeTokenSpans(body, outLen, seed, token, epoch);
            case 7: return decodeMeta(body, outLen, seed, token, epoch, stage);
            default: throw new IllegalStateException("unknown hetero layer " + layer);
        }
    }

    private static byte[] encodeStack(byte[] in, int seed, int token, int epoch, int stage) throws IOException {
        int frameSize = 13 + (int) ((mix((long) seed ^ token ^ 0x53544143L) >>> 8) & 15L);
        int count = (in.length + frameSize - 1) / frameSize;
        ByteArrayOutputStream bo = new ByteArrayOutputStream(in.length + count * 4 + 8);
        DataOutputStream d = new DataOutputStream(bo);
        d.writeInt(frameSize);
        d.writeInt(count);
        for (int i = count - 1; i >= 0; --i) {
            int off = i * frameSize;
            int len = Math.min(frameSize, in.length - off);
            d.writeInt(len);
            for (int j = 0; j < len; ++j) {
                int k = ksByte(token ^ (epoch * 31) ^ (stage * 17), j);
                d.writeByte(in[off + j] ^ k);
            }
        }
        d.flush();
        return bo.toByteArray();
    }

    private static byte[] decodeStack(byte[] body, int outLen, int seed, int token,
                                      int epoch, int stage) throws IOException {
        DataInputStream di = new DataInputStream(new ByteArrayInputStream(body));
        int frameSize = di.readInt();
        int count = di.readInt();
        if (frameSize <= 0 || count < 0 || (long) frameSize * count < outLen) {
            throw new IllegalStateException("hetero stack geometry invalid");
        }
        byte[][] frames = new byte[count][];
        for (int i = 0; i < count; ++i) {
            int len = di.readInt();
            if (len < 0 || len > frameSize) throw new IllegalStateException("hetero stack frame length invalid");
            frames[count - 1 - i] = readXor(di, len, token ^ (epoch * 31) ^ (stage * 17), 0);
        }
        byte[] out = new byte[outLen];
        int p = 0;
        for (byte[] f : frames) {
            if (p + f.length > out.length) throw new IllegalStateException("hetero stack overflow");
            System.arraycopy(f, 0, out, p, f.length);
            p += f.length;
        }
        if (p != outLen) throw new IllegalStateException("hetero stack length mismatch");
        return out;
    }

    private static byte[] encodeRegister(byte[] in, int seed, int token, int epoch, int stage) throws IOException {
        int rot = 1 + (int) ((mix((long) seed ^ token ^ 0x52454731L) >>> 8) % 31);
        int words = (in.length + 3) / 4;
        ByteArrayOutputStream bo = new ByteArrayOutputStream(words * 4 + 8);
        DataOutputStream d = new DataOutputStream(bo);
        d.writeInt(rot);
        d.writeInt(words);
        for (int w = 0; w < words; ++w) {
            int v = 0;
            for (int b = 0; b < 4; ++b) {
                int idx = w * 4 + b;
                if (idx < in.length) v |= (in[idx] & 0xFF) << (8 * b);
            }
            v = Integer.rotateLeft(v, rot) ^ (int) mix((long) token ^ (long) w ^ epoch ^ stage);
            d.writeInt(v);
        }
        d.flush();
        return bo.toByteArray();
    }

    private static byte[] decodeRegister(byte[] body, int outLen, int seed, int token,
                                         int epoch, int stage) throws IOException {
        DataInputStream di = new DataInputStream(new ByteArrayInputStream(body));
        int rot = di.readInt();
        int words = di.readInt();
        if (rot < 0 || rot > 31 || words < 0 || words * 4 < outLen || words > outLen / 4 + 1) {
            throw new IllegalStateException("hetero register geometry invalid");
        }
        byte[] out = new byte[outLen];
        for (int w = 0; w < words; ++w) {
            int v = di.readInt() ^ (int) mix((long) token ^ (long) w ^ epoch ^ stage);
            v = Integer.rotateRight(v, rot);
            for (int b = 0; b < 4; ++b) {
                int idx = w * 4 + b;
                if (idx < outLen) out[idx] = (byte) (v >>> (8 * b));
            }
        }
        if (di.available() != 0) throw new IllegalStateException("hetero register trailing bytes");
        return out;
    }

    private static byte[] encodeDataflow(byte[] in, int seed, int token, int epoch) throws IOException {
        int chunk = 17 + (int) ((mix((long) seed ^ token ^ 0x44415441L) >>> 8) & 15L);
        int count = (in.length + chunk - 1) / chunk;
        int[] order = permutation(count, mix((long) seed ^ token ^ 0x44415442L ^ epoch));
        ByteArrayOutputStream bo = new ByteArrayOutputStream(in.length + count * 16 + 8);
        DataOutputStream d = new DataOutputStream(bo);
        d.writeInt(chunk);
        d.writeInt(count);
        for (int p = 0; p < count; ++p) {
            int logical = order[p];
            int off = logical * chunk;
            int len = Math.min(chunk, in.length - off);
            int tok = (int) mix((long) token ^ ((long) logical * 0x9E3779B97F4A7C15L) ^ epoch);
            d.writeInt(logical);
            d.writeInt(len);
            d.writeInt(tok);
            for (int j = 0; j < len; ++j) d.writeByte(in[off + j] ^ ksByte(tok, j));
        }
        d.flush();
        return bo.toByteArray();
    }

    private static byte[] decodeDataflow(byte[] body, int outLen, int seed, int token,
                                         int epoch) throws IOException {
        DataInputStream di = new DataInputStream(new ByteArrayInputStream(body));
        int chunk = di.readInt();
        int count = di.readInt();
        if (chunk <= 0 || count < 0 || count > outLen + 1) {
            throw new IllegalStateException("hetero dataflow geometry invalid");
        }
        byte[] out = new byte[outLen];
        boolean[] seen = new boolean[count];
        for (int p = 0; p < count; ++p) {
            int logical = di.readInt();
            int len = di.readInt();
            int tok = di.readInt();
            if (logical < 0 || logical >= count || seen[logical] || len < 0 || len > chunk) {
                throw new IllegalStateException("hetero dataflow packet invalid");
            }
            seen[logical] = true;
            int off = logical * chunk;
            if (off + len > outLen) throw new IllegalStateException("hetero dataflow packet overflow");
            int expectLen = Math.min(chunk, outLen - off);
            if (len != expectLen) throw new IllegalStateException("hetero dataflow length mismatch");
            for (int j = 0; j < len; ++j) out[off + j] = (byte) (di.readByte() ^ ksByte(tok, j));
        }
        if (di.available() != 0) throw new IllegalStateException("hetero dataflow trailing bytes");
        return out;
    }

    private static byte[] encodeControlFlow(byte[] in, int seed, int token, int epoch) throws IOException {
        int chunk = 11 + (int) ((mix((long) seed ^ token ^ 0x43544631L) >>> 8) & 15L);
        int count = (in.length + chunk - 1) / chunk;
        int[] order = permutation(count, mix((long) seed ^ token ^ 0x43544632L ^ epoch));
        int[] physical = new int[count];
        int[] logicalAt = new int[count];
        int[] next = new int[count];
        for (int logical = 0; logical < count; ++logical) {
            int phys = order[logical];
            physical[logical] = phys;
            logicalAt[phys] = logical;
        }
        for (int logical = 0; logical < count; ++logical) {
            int phys = physical[logical];
            next[phys] = logical + 1 < count ? physical[logical + 1] : -1;
        }
        ByteArrayOutputStream bo = new ByteArrayOutputStream(in.length + count * 20 + 12);
        DataOutputStream d = new DataOutputStream(bo);
        d.writeInt(chunk);
        d.writeInt(count);
        d.writeInt(count == 0 ? -1 : physical[0]);
        for (int phys = 0; phys < count; ++phys) {
            int logical = logicalAt[phys];
            int off = logical * chunk;
            int len = Math.min(chunk, in.length - off);
            int tok = (int) mix((long) token ^ ((long) phys * 0xD6E8FEB86659FD93L) ^ epoch);
            d.writeInt(next[phys]);
            d.writeInt(logical);
            d.writeInt(len);
            d.writeInt(tok);
            for (int j = 0; j < len; ++j) d.writeByte(in[off + j] ^ ksByte(tok, j));
        }
        d.flush();
        return bo.toByteArray();
    }

    private static byte[] decodeControlFlow(byte[] body, int outLen, int seed, int token,
                                            int epoch) throws IOException {
        DataInputStream di = new DataInputStream(new ByteArrayInputStream(body));
        int chunk = di.readInt();
        int count = di.readInt();
        int entry = di.readInt();
        if (chunk <= 0 || count < 0 || count > outLen + 1) {
            throw new IllegalStateException("hetero control-flow geometry invalid");
        }
        int[] next = new int[count];
        int[] logical = new int[count];
        int[] len = new int[count];
        int[] tok = new int[count];
        byte[][] data = new byte[count][];
        for (int phys = 0; phys < count; ++phys) {
            next[phys] = di.readInt();
            logical[phys] = di.readInt();
            len[phys] = di.readInt();
            tok[phys] = di.readInt();
            if (len[phys] < 0 || len[phys] > chunk) throw new IllegalStateException("hetero CF block len invalid");
            data[phys] = new byte[len[phys]];
            for (int j = 0; j < len[phys]; ++j) {
                data[phys][j] = (byte) (di.readByte() ^ ksByte(tok[phys], j));
            }
        }
        if (di.available() != 0) throw new IllegalStateException("hetero control-flow trailing bytes");
        byte[] out = new byte[outLen];
        boolean[] visited = new boolean[count];
        int cur = entry;
        int visitedCount = 0;
        while (cur != -1) {
            if (cur < 0 || cur >= count || visited[cur]) {
                throw new IllegalStateException("hetero control-flow cycle/range invalid");
            }
            visited[cur] = true;
            ++visitedCount;
            int l = logical[cur];
            if (l < 0 || l >= count) throw new IllegalStateException("hetero CF logical index invalid");
            int off = l * chunk;
            if (off + len[cur] > outLen) throw new IllegalStateException("hetero CF overflow");
            int expectLen = Math.min(chunk, outLen - off);
            if (len[cur] != expectLen) throw new IllegalStateException("hetero CF length mismatch");
            System.arraycopy(data[cur], 0, out, off, len[cur]);
            cur = next[cur];
        }
        if (visitedCount != count) throw new IllegalStateException("hetero control-flow incomplete chain");
        return out;
    }

    private static byte[] encodeTokenSpans(byte[] in, int seed, int token, int epoch) throws IOException {
        int span = 7 + (int) ((mix((long) seed ^ token ^ 0x544F4B45L) >>> 8) & 15L);
        int count = (in.length + span - 1) / span;
        ByteArrayOutputStream bo = new ByteArrayOutputStream(in.length + count * 8 + 12);
        DataOutputStream d = new DataOutputStream(bo);
        d.writeInt(span);
        d.writeInt(count);
        d.writeInt(token ^ epoch);
        for (int i = 0; i < count; ++i) {
            int off = i * span;
            int len = Math.min(span, in.length - off);
            int tok = evolveToken(token ^ epoch, i);
            d.writeInt(len);
            d.writeInt(tok);
            for (int j = 0; j < len; ++j) d.writeByte(in[off + j] ^ ksByte(tok, j));
        }
        d.flush();
        return bo.toByteArray();
    }

    private static byte[] decodeTokenSpans(byte[] body, int outLen, int seed, int token,
                                           int epoch) throws IOException {
        DataInputStream di = new DataInputStream(new ByteArrayInputStream(body));
        int span = di.readInt();
        int count = di.readInt();
        int base = di.readInt();
        if (span <= 0 || count < 0 || count > outLen + 1) {
            throw new IllegalStateException("hetero token geometry invalid");
        }
        byte[] out = new byte[outLen];
        int p = 0;
        for (int i = 0; i < count; ++i) {
            int len = di.readInt();
            int tok = di.readInt();
            if (tok != evolveToken(base, i)) throw new IllegalStateException("hetero token chain mismatch");
            if (len < 0 || p + len > outLen) throw new IllegalStateException("hetero token span overflow");
            for (int j = 0; j < len; ++j) out[p++] = (byte) (di.readByte() ^ ksByte(tok, j));
        }
        if (p != outLen || di.available() != 0) throw new IllegalStateException("hetero token length mismatch");
        return out;
    }

    private static byte[] encodeMeta(byte[] in, int seed, int token, int epoch, int stage) throws IOException {
        int[] pool = new int[] { 1, 2, 3, 4, 5 };
        shuffleInts(pool, mix((long) seed ^ token ^ epoch ^ 0x4D455441L));
        int opCount = 2 + (int) ((mix((long) seed ^ token ^ 0x4D455442L) >>> 32) & 1L);
        int[] ops = Arrays.copyOf(pool, opCount);
        int[] innerTokens = new int[opCount];
        for (int i = 0; i < opCount; ++i) {
            innerTokens[i] = (int) mix((long) token ^ ((long) (i + 1) * 0x9E3779B97F4A7C15L) ^ epoch);
        }
        byte[] cur = in;
        for (int i = 0; i < opCount; ++i) {
            cur = wrapLayer(ops[i], cur, seed, innerTokens[i], epoch, i);
        }
        ByteArrayOutputStream bo = new ByteArrayOutputStream(cur.length + opCount * 12 + 8);
        DataOutputStream d = new DataOutputStream(bo);
        d.writeInt(opCount);
        for (int i = 0; i < opCount; ++i) {
            d.writeInt(layerTag(seed, innerTokens[i], epoch, i, ops[i]));
            d.writeInt(ops[i]);
            d.writeInt(innerTokens[i]);
        }
        d.writeInt(cur.length);
        d.write(cur);
        d.flush();
        return bo.toByteArray();
    }

    private static byte[] decodeMeta(byte[] body, int outLen, int seed, int token,
                                     int epoch, int stage) throws IOException {
        DataInputStream di = new DataInputStream(new ByteArrayInputStream(body));
        int opCount = di.readInt();
        if (opCount < 1 || opCount > 5) throw new IllegalStateException("hetero meta op count invalid");
        int[] ops = new int[opCount];
        int[] innerTokens = new int[opCount];
        for (int i = 0; i < opCount; ++i) {
            int tag = di.readInt();
            int op = di.readInt();
            int tok = di.readInt();
            if (op < 1 || op > 5) throw new IllegalStateException("hetero meta op invalid");
            if (tag != layerTag(seed, tok, epoch, i, op)) {
                throw new IllegalStateException("hetero meta op tag mismatch");
            }
            ops[i] = op;
            innerTokens[i] = tok;
        }
        int len = di.readInt();
        if (len < 0 || len != di.available()) throw new IllegalStateException("hetero meta body length mismatch");
        byte[] cur = new byte[len];
        di.readFully(cur);
        for (int i = opCount - 1; i >= 0; --i) {
            cur = unwrapLayer(ops[i], cur, seed, innerTokens[i], epoch, i);
        }
        if (cur.length != outLen) throw new IllegalStateException("hetero meta decoded length mismatch");
        return cur;
    }

    private static int evolveToken(int token, int index) {
        return (int) mix((long) token ^ ((long) (index + 1) * 0xBF58476D1CE4E5B9L));
    }

    private static int ksByte(int token, int pos) {
        long z = mix((long) token ^ ((long) (pos >>> 3) * 0x9E3779B97F4A7C15L));
        int sh = 56 - ((pos & 7) * 8);
        return (int) ((z >>> sh) & 0xFFL);
    }

    private static byte[] readXor(DataInputStream di, int len, int token, int posBase) throws IOException {
        byte[] out = new byte[len];
        for (int i = 0; i < len; ++i) out[i] = (byte) (di.readByte() ^ ksByte(token, posBase + i));
        return out;
    }

    private static int[] permutation(int n, long seed) {
        int[] p = new int[Math.max(0, n)];
        for (int i = 0; i < p.length; ++i) p[i] = i;
        long st = seed;
        for (int i = p.length - 1; i > 0; --i) {
            st = mix(st + 0x9E3779B97F4A7C15L);
            int j = (int) ((st >>> 32) & 0x7FFFFFFFL) % (i + 1);
            int t = p[i]; p[i] = p[j]; p[j] = t;
        }
        return p;
    }

    private static void shuffleInts(int[] a, long seed) {
        long st = seed;
        for (int i = a.length - 1; i > 0; --i) {
            st = mix(st + 0x9E3779B97F4A7C15L);
            int j = (int) ((st >>> 32) & 0x7FFFFFFFL) % (i + 1);
            int t = a[i]; a[i] = a[j]; a[j] = t;
        }
    }

    public static byte[] packBackend(int backendKind, String owner, String name, String desc,
                                     int maxLocals, int maxStack, int argCount, int retSort,
                                     int registerCount, int[] argSorts, int[][] exceptions,
                                     Object[] cpRaw, byte[] code, byte[] wrappedKey,
                                     byte[] nonce, byte[] tag) {
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bo);
            d.writeInt(backendKind);
            writeUtf(d, owner);
            writeUtf(d, name);
            writeUtf(d, desc);
            d.writeInt(maxLocals);
            d.writeInt(maxStack);
            d.writeInt(argCount);
            d.writeInt(retSort);
            d.writeInt(registerCount);
            int[] sorts = argSorts == null ? new int[0] : argSorts;
            d.writeInt(sorts.length);
            for (int s : sorts) d.writeInt(s);
            int[][] ex = exceptions == null ? new int[0][] : exceptions;
            d.writeInt(ex.length);
            for (int[] row : ex) {
                if (row == null) { d.writeInt(0); continue; }
                d.writeInt(row.length);
                for (int v : row) d.writeInt(v);
            }
            Object[] cp = cpRaw == null ? new Object[0] : cpRaw;
            d.writeInt(cp.length);
            for (Object item : cp) writeUtf(d, item == null ? null : String.valueOf(item));
            writeBytes(d, code);
            writeBytes(d, wrappedKey);
            writeBytes(d, nonce);
            writeBytes(d, tag);
            d.flush();
            return bo.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("hetero backend bundle serialize failed", e);
        }
    }

    private static final class BackendBundle {
        int kind;
        String owner, name, desc;
        int maxLocals, maxStack, argCount, retSort, registerCount;
        int[] argSorts;
        int[][] exceptions;
        Object[] cpRaw;
        byte[] code, wrappedKey, nonce, tag;
    }

    private static BackendBundle unpackBackend(byte[] canonical) {
        try {
            DataInputStream di = new DataInputStream(new ByteArrayInputStream(canonical));
            BackendBundle b = new BackendBundle();
            b.kind = di.readInt();
            if (b.kind < 1 || b.kind > 3) throw new IllegalStateException("hetero backend kind invalid");
            b.owner = readUtf(di);
            b.name = readUtf(di);
            b.desc = readUtf(di);
            b.maxLocals = di.readInt();
            b.maxStack = di.readInt();
            b.argCount = di.readInt();
            b.retSort = di.readInt();
            b.registerCount = di.readInt();
            int sc = di.readInt();
            if (sc < 0 || sc > 65535) throw new IllegalStateException("hetero arg sort count invalid");
            b.argSorts = new int[sc];
            for (int i = 0; i < sc; ++i) b.argSorts[i] = di.readInt();
            int ec = di.readInt();
            if (ec < 0 || ec > 65535) throw new IllegalStateException("hetero exception count invalid");
            b.exceptions = new int[ec][];
            for (int i = 0; i < ec; ++i) {
                int rc = di.readInt();
                if (rc < 0 || rc > 64) throw new IllegalStateException("hetero exception row invalid");
                b.exceptions[i] = new int[rc];
                for (int j = 0; j < rc; ++j) b.exceptions[i][j] = di.readInt();
            }
            int cc = di.readInt();
            if (cc < 0 || cc > 4_000_000) throw new IllegalStateException("hetero cp count invalid");
            b.cpRaw = new Object[cc];
            for (int i = 0; i < cc; ++i) b.cpRaw[i] = readUtf(di);
            b.code = readBytes(di);
            b.wrappedKey = readBytes(di);
            b.nonce = readBytes(di);
            b.tag = readBytes(di);
            if (di.available() != 0) throw new IllegalStateException("hetero backend trailing bytes");
            return b;
        } catch (EOFException e) {
            throw new IllegalStateException("hetero backend bundle truncated", e);
        } catch (IOException e) {
            throw new IllegalStateException("hetero backend bundle decode failed", e);
        }
    }

    private static Object executeBackend(BackendBundle b, HeteroMethod hm,
                                         Object instance, Object[] args) throws Throwable {
        try {
            ClassLoader cl = hm.ownerClass != null
                    ? hm.ownerClass.getClassLoader()
                    : Thread.currentThread().getContextClassLoader();
            if (cl == null) cl = HeteroVmpRuntime.class.getClassLoader();
            if (b.kind == BACKEND_V1) return executeLegacyV1(b, hm, instance, args, cl);
            if (b.kind == BACKEND_V2) return executeLegacyV2(b, hm, instance, args, cl);
            if (b.kind == BACKEND_V3) return executeLegacyV3(b, hm, instance, args, cl);
            throw new IllegalStateException("hetero backend kind " + b.kind);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            Throwable cause = ite.getTargetException();
            throw cause == null ? ite : cause;
        } catch (java.lang.reflect.UndeclaredThrowableException ute) {
            Throwable cause = ute.getCause();
            throw cause == null ? ute : cause;
        } catch (java.lang.ReflectiveOperationException roe) {
            throw new IllegalStateException("hetero legacy backend link failed", roe);
        }
    }

    private static Object executeLegacyV1(BackendBundle b, HeteroMethod hm,
                                          Object instance, Object[] args,
                                          ClassLoader cl) throws Throwable {
        Class<?> interp = Class.forName("com.kbox.runtime.VmpInterpreter", true, cl);
        Class<?> mc = Class.forName("com.kbox.runtime.VmpInterpreter$VmpMethod", true, cl);
        Object method = mc.getConstructor(byte[].class, Object[].class, byte[].class,
                int.class, int.class, int.class, int.class, int[][].class)
                .newInstance(b.code, b.cpRaw, b.wrappedKey, b.maxLocals, b.maxStack,
                        b.argCount, b.retSort, b.exceptions);
        if (hm.ownerClass != null) {
            interp.getMethod("bindOwner", mc, Class.class).invoke(null, method, hm.ownerClass);
        }
        return interp.getMethod("execute", mc, Object.class, Object[].class)
                .invoke(null, method, instance, args);
    }

    private static Object executeLegacyV2(BackendBundle b, HeteroMethod hm,
                                          Object instance, Object[] args,
                                          ClassLoader cl) throws Throwable {
        Class<?> interp = Class.forName("com.kbox.runtime.VmpInterpreterV2", true, cl);
        Class<?> mc = Class.forName("com.kbox.runtime.VmpInterpreterV2$V2Method", true, cl);
        Object method = mc.getConstructor(byte[].class, byte[].class, byte[].class, byte[].class,
                String.class, String.class, String.class, int.class, int.class, int.class,
                int.class, int[].class).newInstance(b.code, b.wrappedKey, b.nonce, b.tag,
                b.owner, b.name, b.desc, b.maxLocals, b.maxStack, b.argCount,
                b.retSort, b.argSorts);
        if (hm.ownerClass != null) {
            interp.getMethod("bindOwner", mc, Class.class).invoke(null, method, hm.ownerClass);
        }
        return interp.getMethod("execute", mc, Object.class, Object[].class)
                .invoke(null, method, instance, args);
    }

    private static Object executeLegacyV3(BackendBundle b, HeteroMethod hm,
                                          Object instance, Object[] args,
                                          ClassLoader cl) throws Throwable {
        Class<?> interp = Class.forName("com.kbox.runtime.VmpInterpreterV3", true, cl);
        Class<?> mc = Class.forName("com.kbox.runtime.VmpInterpreterV3$V3Method", true, cl);
        Object method = mc.getConstructor(byte[].class, byte[].class, byte[].class, byte[].class,
                String.class, String.class, String.class, int.class, int.class, int.class,
                int.class, int[].class, int.class).newInstance(b.code, b.wrappedKey,
                b.nonce, b.tag, b.owner, b.name, b.desc, b.maxLocals, b.maxStack,
                b.argCount, b.retSort, b.argSorts, b.registerCount);
        if (hm.ownerClass != null) {
            interp.getMethod("bindOwner", mc, Class.class).invoke(null, method, hm.ownerClass);
            if (hm.ownerInternalName != null) {
                interp.getMethod("bindOwnerName", mc, String.class)
                        .invoke(null, method, hm.ownerInternalName);
            }
            if (hm.ownerLookup != null) {
                interp.getMethod("bindOwnerLookup", mc, MethodHandles.Lookup.class, Class.class)
                        .invoke(null, method, hm.ownerLookup, hm.ownerClass);
            }
        }
        return interp.getMethod("execute", mc, Object.class, Object[].class)
                .invoke(null, method, instance, args);
    }

    // ---------------- KH2 seven-engine independent bundle ----------------
    private static final int KH2_MAGIC = 0x4B483242;
    private static final int KH2_VERSION = 2;

    private static final class EngineBundle {
        int archId;
        int engineSeed;
        int maxLocals;
        int maxStack;
        int argCount;
        int retSort;
        int registerCount;
        int[] argSorts;
        byte[] cipher;
        byte[] wrappedKey;
        byte[] nonce;
        byte[] tag;
    }

    private static final class IndependentBundle {
        String owner;
        String name;
        String desc;
        EngineBundle[] engines;
    }

    private static Object executeIndependent(byte[] canonical, int mode, HeteroMethod hm,
                                             Object instance, Object[] args) throws Throwable {
        IndependentBundle ib = unpackIndependent(canonical);
        EngineBundle selected = null;
        for (EngineBundle eb : ib.engines) {
            if (eb.archId == mode) { selected = eb; break; }
        }
        if (selected == null) {
            throw new IllegalStateException("KH2 architecture image missing for mode " + mode);
        }
        switch (selected.archId) {
            case ARCH_STACK: {
                VmEngineA.AMethod m = new VmEngineA.AMethod(selected.cipher,
                        selected.wrappedKey, selected.nonce, selected.tag,
                        ib.owner, ib.name, ib.desc, selected.maxLocals, selected.maxStack,
                        selected.argCount, selected.retSort, selected.argSorts,
                        selected.registerCount, selected.engineSeed);
                bindIndependentA(m, hm);
                return VmEngineA.execute(m, instance, args);
            }
            case ARCH_REGISTER: {
                VmEngineB.BMethod m = new VmEngineB.BMethod(selected.cipher,
                        selected.wrappedKey, selected.nonce, selected.tag,
                        ib.owner, ib.name, ib.desc, selected.maxLocals, selected.maxStack,
                        selected.argCount, selected.retSort, selected.argSorts,
                        selected.registerCount, selected.engineSeed);
                bindIndependentB(m, hm);
                return VmEngineB.execute(m, instance, args);
            }
            case ARCH_DATAFLOW: {
                VmEngineC.CMethod m = new VmEngineC.CMethod(selected.cipher,
                        selected.wrappedKey, selected.nonce, selected.tag,
                        ib.owner, ib.name, ib.desc, selected.maxLocals, selected.maxStack,
                        selected.argCount, selected.retSort, selected.argSorts,
                        selected.registerCount, selected.engineSeed);
                bindIndependentC(m, hm);
                return VmEngineC.execute(m, instance, args);
            }
            case ARCH_CONTROL_FLOW: {
                VmEngineD.DMethod m = new VmEngineD.DMethod(selected.cipher,
                        selected.wrappedKey, selected.nonce, selected.tag,
                        ib.owner, ib.name, ib.desc, selected.maxLocals, selected.maxStack,
                        selected.argCount, selected.retSort, selected.argSorts,
                        selected.registerCount, selected.engineSeed);
                bindIndependentD(m, hm);
                return VmEngineD.execute(m, instance, args);
            }
            case ARCH_TOKEN: {
                VmEngineE.EMethod m = new VmEngineE.EMethod(selected.cipher,
                        selected.wrappedKey, selected.nonce, selected.tag,
                        ib.owner, ib.name, ib.desc, selected.maxLocals, selected.maxStack,
                        selected.argCount, selected.retSort, selected.argSorts,
                        selected.registerCount, selected.engineSeed);
                bindIndependentE(m, hm);
                return VmEngineE.execute(m, instance, args);
            }
            case ARCH_HYBRID: {
                VmEngineF.FMethod m = new VmEngineF.FMethod(selected.cipher,
                        selected.wrappedKey, selected.nonce, selected.tag,
                        ib.owner, ib.name, ib.desc, selected.maxLocals, selected.maxStack,
                        selected.argCount, selected.retSort, selected.argSorts,
                        selected.registerCount, selected.engineSeed);
                bindIndependentF(m, hm);
                return VmEngineF.execute(m, instance, args);
            }
            case ARCH_META: {
                VmEngineG.GMethod m = new VmEngineG.GMethod(selected.cipher,
                        selected.wrappedKey, selected.nonce, selected.tag,
                        ib.owner, ib.name, ib.desc, selected.maxLocals, selected.maxStack,
                        selected.argCount, selected.retSort, selected.argSorts,
                        selected.registerCount, selected.engineSeed);
                bindIndependentG(m, hm);
                return VmEngineG.execute(m, instance, args);
            }
            default:
                throw new IllegalStateException("KH2 unknown architecture " + selected.archId);
        }
    }

    private static void bindIndependentA(VmEngineA.AMethod m, HeteroMethod hm) {
        if (hm.ownerClass != null) {
            VmEngineA.bindOwner(m, hm.ownerClass);
            if (hm.ownerInternalName != null) VmEngineA.bindOwnerName(m, hm.ownerInternalName);
            if (hm.ownerLookup != null) VmEngineA.bindOwnerLookup(m, hm.ownerLookup, hm.ownerClass);
        }
        VmEngineA.bindLinkContext(m, hm);
    }
    private static void bindIndependentB(VmEngineB.BMethod m, HeteroMethod hm) {
        if (hm.ownerClass != null) {
            VmEngineB.bindOwner(m, hm.ownerClass);
            if (hm.ownerInternalName != null) VmEngineB.bindOwnerName(m, hm.ownerInternalName);
            if (hm.ownerLookup != null) VmEngineB.bindOwnerLookup(m, hm.ownerLookup, hm.ownerClass);
        }
        VmEngineB.bindLinkContext(m, hm);
    }
    private static void bindIndependentC(VmEngineC.CMethod m, HeteroMethod hm) {
        if (hm.ownerClass != null) {
            VmEngineC.bindOwner(m, hm.ownerClass);
            if (hm.ownerInternalName != null) VmEngineC.bindOwnerName(m, hm.ownerInternalName);
            if (hm.ownerLookup != null) VmEngineC.bindOwnerLookup(m, hm.ownerLookup, hm.ownerClass);
        }
        VmEngineC.bindLinkContext(m, hm);
    }
    private static void bindIndependentD(VmEngineD.DMethod m, HeteroMethod hm) {
        if (hm.ownerClass != null) {
            VmEngineD.bindOwner(m, hm.ownerClass);
            if (hm.ownerInternalName != null) VmEngineD.bindOwnerName(m, hm.ownerInternalName);
            if (hm.ownerLookup != null) VmEngineD.bindOwnerLookup(m, hm.ownerLookup, hm.ownerClass);
        }
        VmEngineD.bindLinkContext(m, hm);
    }
    private static void bindIndependentE(VmEngineE.EMethod m, HeteroMethod hm) {
        if (hm.ownerClass != null) {
            VmEngineE.bindOwner(m, hm.ownerClass);
            if (hm.ownerInternalName != null) VmEngineE.bindOwnerName(m, hm.ownerInternalName);
            if (hm.ownerLookup != null) VmEngineE.bindOwnerLookup(m, hm.ownerLookup, hm.ownerClass);
        }
        VmEngineE.bindLinkContext(m, hm);
    }
    private static void bindIndependentF(VmEngineF.FMethod m, HeteroMethod hm) {
        if (hm.ownerClass != null) {
            VmEngineF.bindOwner(m, hm.ownerClass);
            if (hm.ownerInternalName != null) VmEngineF.bindOwnerName(m, hm.ownerInternalName);
            if (hm.ownerLookup != null) VmEngineF.bindOwnerLookup(m, hm.ownerLookup, hm.ownerClass);
        }
        VmEngineF.bindLinkContext(m, hm);
    }
    private static void bindIndependentG(VmEngineG.GMethod m, HeteroMethod hm) {
        if (hm.ownerClass != null) {
            VmEngineG.bindOwner(m, hm.ownerClass);
            if (hm.ownerInternalName != null) VmEngineG.bindOwnerName(m, hm.ownerInternalName);
            if (hm.ownerLookup != null) VmEngineG.bindOwnerLookup(m, hm.ownerLookup, hm.ownerClass);
        }
        VmEngineG.bindLinkContext(m, hm);
    }

    private static IndependentBundle unpackIndependent(byte[] canonical) {
        try {
            DataInputStream di = new DataInputStream(new ByteArrayInputStream(canonical));
            if (di.readInt() != KH2_MAGIC) throw new IllegalStateException("KH2 magic mismatch");
            if (di.readInt() != KH2_VERSION) throw new IllegalStateException("KH2 version mismatch");
            int count = di.readInt();
            if (count != 7) throw new IllegalStateException("KH2 architecture count invalid");
            IndependentBundle ib = new IndependentBundle();
            ib.owner = readUtf(di);
            ib.name = readUtf(di);
            ib.desc = readUtf(di);
            if (ib.owner == null || ib.name == null || ib.desc == null) {
                throw new IllegalStateException("KH2 method metadata missing");
            }
            ib.engines = new EngineBundle[7];
            boolean[] seen = new boolean[8];
            for (int i = 0; i < 7; ++i) {
                EngineBundle eb = new EngineBundle();
                eb.archId = di.readInt();
                eb.engineSeed = di.readInt();
                eb.maxLocals = di.readInt();
                eb.maxStack = di.readInt();
                eb.argCount = di.readInt();
                eb.retSort = di.readInt();
                eb.registerCount = di.readInt();
                int sc = di.readInt();
                if (eb.archId < 1 || eb.archId > 7 || seen[eb.archId]) {
                    throw new IllegalStateException("KH2 architecture id invalid");
                }
                seen[eb.archId] = true;
                if (eb.maxLocals < 0 || eb.maxStack < 0 || eb.argCount < 0
                        || eb.registerCount < 0 || sc != eb.argCount || sc > 65535) {
                    throw new IllegalStateException("KH2 engine metadata invalid");
                }
                eb.argSorts = new int[sc];
                for (int j = 0; j < sc; ++j) eb.argSorts[j] = di.readInt();
                eb.cipher = readBytes(di);
                eb.wrappedKey = readBytes(di);
                eb.nonce = readBytes(di);
                eb.tag = readBytes(di);
                if (eb.cipher == null || eb.wrappedKey == null
                        || eb.nonce == null || eb.tag == null) {
                    throw new IllegalStateException("KH2 engine image missing");
                }
                ib.engines[i] = eb;
            }
            if (di.available() != 0) throw new IllegalStateException("KH2 trailing bytes");
            return ib;
        } catch (EOFException e) {
            throw new IllegalStateException("KH2 bundle truncated", e);
        } catch (IOException e) {
            throw new IllegalStateException("KH2 bundle read failed", e);
        }
    }

    private static void writeUtf(DataOutputStream d, String s) throws IOException {
        if (s == null) { d.writeInt(-1); return; }
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        d.writeInt(b.length);
        d.write(b);
    }

    private static String readUtf(DataInputStream di) throws IOException {
        int len = di.readInt();
        if (len == -1) return null;
        if (len < 0 || len > 4_000_000) throw new IllegalStateException("hetero string length invalid");
        byte[] b = new byte[len];
        di.readFully(b);
        return new String(b, StandardCharsets.UTF_8);
    }

    private static void writeBytes(DataOutputStream d, byte[] b) throws IOException {
        if (b == null) { d.writeInt(-1); return; }
        d.writeInt(b.length);
        d.write(b);
    }

    private static byte[] readBytes(DataInputStream di) throws IOException {
        int len = di.readInt();
        if (len == -1) return null;
        if (len < 0 || len > 64_000_000) throw new IllegalStateException("hetero byte array length invalid");
        byte[] b = new byte[len];
        di.readFully(b);
        return b;
    }

    private static int parseIntField(String s, char prefix) {
        if (s.length() < 2 || s.charAt(0) != prefix) {
            throw new IllegalArgumentException("hetero plan field " + prefix);
        }
        return Integer.parseInt(s.substring(1));
    }

    private static int[] parseIntList(String s, char prefix) {
        if (s.length() < 1 || s.charAt(0) != prefix) {
            throw new IllegalArgumentException("hetero plan list " + prefix);
        }
        String body = s.substring(1);
        if (body.isEmpty()) return new int[0];
        String[] p = body.split(",");
        int[] out = new int[p.length];
        for (int i = 0; i < p.length; ++i) out[i] = Integer.parseInt(p[i]);
        return out;
    }

    private static int[] parseEdges(String s) {
        if (s.length() < 1 || s.charAt(0) != 'E') throw new IllegalArgumentException("hetero plan edges");
        String body = s.substring(1);
        if (body.isEmpty()) return new int[0];
        String[] p = body.split(",");
        int[] out = new int[p.length * 2];
        for (int i = 0; i < p.length; ++i) {
            int x = p[i].indexOf('>');
            if (x <= 0) throw new IllegalArgumentException("hetero edge syntax");
            out[i * 2] = Integer.parseInt(p[i].substring(0, x));
            out[i * 2 + 1] = Integer.parseInt(p[i].substring(x + 1));
        }
        return out;
    }

    private static int magicOf(int seed) {
        return (int) mix((long) seed ^ 0x4B48564DL);
    }

    /** SplitMix64 finalizer; identical to {@code HeteroVmp.mix}. */
    private static long mix(long z) {
        z += 0x9E3779B97F4A7C15L;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }
}
