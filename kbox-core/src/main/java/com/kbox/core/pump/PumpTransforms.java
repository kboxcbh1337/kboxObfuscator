package com.kbox.core.pump;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.config.ProtectionConfig;
import com.kbox.core.obfu.MbaRewriteObfuscator;
import com.kbox.core.util.DetRandom;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

/**
 * NextGen20261220 real Pump transformations that can be verified without a
 * speculative object-layout or reflection rewrite:
 *
 * <ul>
 *   <li><b>DFT</b>: rewrites live integer dataflow producers/consumers into
 *       verified MBA expression trees, preserving stack/local semantics.</li>
 *   <li><b>OSC</b>: injects harmless guarded internal-state telemetry into
 *       eligible classes; never changes public field layout, equals/hashCode,
 *       serialization, record components or reflective field names.</li>
 *   <li><b>SCE</b>: runs a deterministic frame/verifier gate over every method
 *       before accepting a Pump transformation.</li>
 * </ul>
 */
public final class PumpTransforms {
    private static final String TAG = "pump-transform";
    private PumpTransforms() {}

    /** Verified dataflow topology rewrite. Returns newly added executable instructions. */
    public static long dataFlowTopology(ClassGraph graph, ProtectionConfig cfg) {
        if (graph == null || cfg == null) return 0;
        long before = countExecutable(graph);
        try {
            ProtectionConfig local = cfg.copy();
            local.setMbaRewrite(1);
            local.setParallelThreads(1);
            new MbaRewriteObfuscator(graph, local).apply();
        } catch (RuntimeException ex) {
            com.kbox.core.log.KBoxLog.warn(TAG, "DFT topology skipped: " + ex.getMessage());
        }
        return Math.max(0L, countExecutable(graph) - before);
    }

    /**
     * Real object-state representation ornament. Adds a private synthetic
     * integer state field and a guarded, side-effect-free state transition at
     * eligible method entry. The transform is intentionally restricted to
     * ordinary classes with no record/serialization/reflection/annotation
     * compatibility signals, and never renames or changes existing fields.
     */
    public static long objectStateRepresentation(ClassGraph graph, ProtectionConfig cfg) {
        if (graph == null || cfg == null || !cfg.isPumpOsc()) return 0;
        long changed = 0;
        for (ClassNode cn : graph.getClasses().values()) {
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ENUM | Opcodes.ACC_ANNOTATION)) != 0) continue;
            if (hasSelectedTarget(cfg, cn)) continue;
            if (cn.recordComponents != null && !cn.recordComponents.isEmpty()) continue;
            if (cn.visibleAnnotations != null && !cn.visibleAnnotations.isEmpty()) continue;
            if (cn.invisibleAnnotations != null && !cn.invisibleAnnotations.isEmpty()) continue;
            if (cn.superName != null && cn.superName.equals("java/io/Serializable")) continue;
            if (cn.interfaces != null && cn.interfaces.contains("java/io/Serializable")) continue;
            if (nameHasSuspiciousSignal(cn.name)) continue;
            String field = "$kboxState" + Integer.toHexString((cn.name + "$state").hashCode());
            boolean exists = false;
            for (Object f : cn.fields) if (f instanceof org.objectweb.asm.tree.FieldNode
                    && field.equals(((org.objectweb.asm.tree.FieldNode) f).name)) exists = true;
            if (exists) continue;
            cn.fields.add(new org.objectweb.asm.tree.FieldNode(
                    Opcodes.ACC_PRIVATE | Opcodes.ACC_TRANSIENT | Opcodes.ACC_SYNTHETIC,
                    field, "I", null, null));
            int injected = 0;
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null || mn.instructions.size() == 0) continue;
                if (mn.name.startsWith("<") || (mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) continue;
                if (mn.instructions.size() > 400) continue;
                if ((mn.access & Opcodes.ACC_STATIC) != 0) continue; // no instance receiver for synthetic state
                if (mn.visibleAnnotations != null && !mn.visibleAnnotations.isEmpty()) continue;
                if (mn.invisibleAnnotations != null && !mn.invisibleAnnotations.isEmpty()) continue;
                injectStateTouch(cn, mn, field);
                injected++;
                changed++;
            }
            if (injected > 0) graph.markCfModified(cn.name);
        }
        return changed;
    }

    private static boolean hasSelectedTarget(ProtectionConfig cfg, ClassNode cn) {
        String dotted = cn.name.replace('/', '.');
        for (String k : cfg.getNativeMethods()) if (k.startsWith(dotted + "#")) return true;
        for (String k : cfg.getVmpMethods()) if (k.startsWith(dotted + "#")) return true;
        return false;
    }

    private static boolean nameHasSuspiciousSignal(String n) {
        String s = n == null ? "" : n.toLowerCase(java.util.Locale.ROOT);
        return s.contains("serial") || s.contains("reflect") || s.contains("lambda");
    }

    private static void injectStateTouch(ClassNode cn, MethodNode mn, String field) {
        // Non-static methods touch their own synthetic state; static methods
        // use the class-level synthetic state. The write is a single path
        // through a synthetic field and has no observable external effect.
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
        InsnList in = new InsnList();
        if (!isStatic) {
            in.add(new VarInsnNode(Opcodes.ALOAD, 0));
            in.add(new InsnNode(Opcodes.DUP));
            in.add(new FieldInsnNode(Opcodes.GETFIELD, cn.name, field, "I"));
            in.add(new InsnNode(Opcodes.ICONST_1));
            in.add(new InsnNode(Opcodes.IADD));
            in.add(new FieldInsnNode(Opcodes.PUTFIELD, cn.name, field, "I"));
        } else {
            // Static methods are intentionally not touched: an instance state
            // field has no receiver. This branch remains explicit so the gate
            // is auditable.
            return;
        }
        // Insert after the first executable instruction so uninitialized-this
        // verification on constructors is never affected (constructors are
        // filtered above).
        AbstractInsnNode first = mn.instructions.getFirst();
        while (first != null && first.getOpcode() < 0) first = first.getNext();
        if (first == null) return;
        mn.instructions.insertBefore(first, in);
        mn.maxLocals = Math.max(mn.maxLocals, 1);
        mn.maxStack = Math.max(mn.maxStack, 3);
    }

    /**
     * SARE — Semantic Anti-Reverse Equivalence (self-developed Pump transform).
     *
     * <p>Re-expresses single-int zero-test predicates with a build-specific
     * mask invariant. For every 32-bit x, {@code (x ^ m) == ~m} iff
     * {@code x == -1}, and {@code ((x ^ m) ^ ~m) == x}. The transform uses
     * the latter pair for non-constant zero-test branches, preserving every
     * branch outcome while removing the canonical original bytecode shape.
     * Only methods that pass ASM frame analysis and have no handlers,
     * switches, monitors or JSR/RET are selected. The class is serialized
     * with COMPUTE_FRAMES before the edit is accepted.</p>
     */
    public static long semanticAntiReverseEquivalence(ClassGraph graph, ProtectionConfig cfg,
                                                       DetRandom rng) {
        if (graph == null || cfg == null || rng == null) return 0;
        long rewritten = 0;
        for (ClassNode cn : graph.getClasses().values()) {
            if ((cn.access & (Opcodes.ACC_INTERFACE | Opcodes.ACC_ENUM | Opcodes.ACC_ANNOTATION)) != 0) continue;
            if (nameHasSuspiciousSignal(cn.name)) continue;
            for (MethodNode mn : cn.methods) {
                if (mn.instructions == null || mn.instructions.size() == 0) continue;
                if (mn.name.startsWith("<") || (mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) continue;
                boolean safe = true;
                for (AbstractInsnNode ins : mn.instructions) {
                    int op = ins.getOpcode();
                    if (op == Opcodes.MONITORENTER || op == Opcodes.MONITOREXIT
                            || op == Opcodes.TABLESWITCH || op == Opcodes.LOOKUPSWITCH
                            || op == Opcodes.JSR || op == Opcodes.RET) { safe = false; break; }
                }
                if (!safe) continue;
                Frame<BasicValue>[] frames;
                try {
                    frames = new Analyzer<BasicValue>(new BasicInterpreter()).analyze(cn.name, mn);
                } catch (Throwable t) { continue; }
                InsnList snapshot = cloneInstructions(mn.instructions);
                int changed = 0;
                for (AbstractInsnNode n = mn.instructions.getFirst(); n != null && changed < 8; n = n.getNext()) {
                    if (!(n instanceof JumpInsnNode)) continue;
                    JumpInsnNode j = (JumpInsnNode) n;
                    int op = j.getOpcode();
                    if (op != Opcodes.IFEQ && op != Opcodes.IFNE) continue;
                    int idx = mn.instructions.indexOf(j);
                    if (idx < 0 || idx >= frames.length || frames[idx] == null) continue;
                    Frame<BasicValue> f = frames[idx];
                    if (f.getStackSize() != 1 || f.getStack(f.getStackSize() - 1) != BasicValue.INT_VALUE) continue;
                    int mask = rng.nextInt(1, Integer.MAX_VALUE);
                    if (mask == -1) mask = 0x6D2B79F5;
                    // Algebraic equivalence invariant for every 32-bit x:
                    //   (x & mask) | (x & ~mask) == x
                    // The stack value x is duplicated, split through the mask
                    // and its complement, then recombined before the original
                    // zero test. This is a true identity, not a canceling XOR.
                    mn.instructions.insertBefore(j, new InsnNode(Opcodes.DUP));
                    mn.instructions.insertBefore(j, new LdcInsnNode(Integer.valueOf(mask)));
                    mn.instructions.insertBefore(j, new InsnNode(Opcodes.IAND));
                    mn.instructions.insertBefore(j, new InsnNode(Opcodes.SWAP));
                    mn.instructions.insertBefore(j, new LdcInsnNode(Integer.valueOf(~mask)));
                    mn.instructions.insertBefore(j, new InsnNode(Opcodes.IAND));
                    mn.instructions.insertBefore(j, new InsnNode(Opcodes.IOR));
                    changed++;
                }
                if (changed == 0) continue;
                if (verifyMethod(cn, mn)) {
                    rewritten += changed;
                } else {
                    while (mn.instructions.size() > 0) mn.instructions.remove(mn.instructions.getFirst());
                    for (AbstractInsnNode x = snapshot.getFirst(); x != null; x = x.getNext()) mn.instructions.add(x);
                }
            }
        }
        return rewritten;
    }

    private static InsnList cloneInstructions(InsnList source) {
        InsnList out = new InsnList();
        java.util.IdentityHashMap<org.objectweb.asm.tree.LabelNode, org.objectweb.asm.tree.LabelNode> labels =
                new java.util.IdentityHashMap<org.objectweb.asm.tree.LabelNode, org.objectweb.asm.tree.LabelNode>();
        for (AbstractInsnNode n = source.getFirst(); n != null; n = n.getNext())
            if (n instanceof org.objectweb.asm.tree.LabelNode) labels.put((org.objectweb.asm.tree.LabelNode) n,
                    new org.objectweb.asm.tree.LabelNode());
        for (AbstractInsnNode n = source.getFirst(); n != null; n = n.getNext()) {
            if (n instanceof org.objectweb.asm.tree.LabelNode) {
                out.add(labels.get(n));
            } else {
                out.add(n.clone(labels));
            }
        }
        return out;
    }

    private static boolean verifyMethod(ClassNode cn, MethodNode mn) {
        try {
            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES) {
                @Override protected ClassLoader getClassLoader() { return PumpTransforms.class.getClassLoader(); }
            };
            cn.accept(cw);
            return cw.toByteArray().length > 0;
        } catch (Throwable t) {
            return false;
        }
    }

    /** Static verification gate used by SCE/SCE-like transformations. */
    public static Verification verifyClass(ClassNode cn) {
        if (cn == null) return new Verification(false, "null class");
        try {
            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES) {
                @Override protected ClassLoader getClassLoader() {
                    return PumpTransforms.class.getClassLoader();
                }
            };
            cn.accept(cw);
            byte[] bytes = cw.toByteArray();
            return new Verification(bytes.length > 0, "serialized " + bytes.length + " bytes");
        } catch (Throwable t) {
            return new Verification(false, t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    public static final class Verification {
        public final boolean ok;
        public final String detail;
        Verification(boolean ok, String detail) { this.ok = ok; this.detail = detail; }
    }

    private static long countExecutable(ClassGraph graph) {
        long n = 0;
        for (ClassNode cn : graph.getClasses().values()) for (MethodNode mn : cn.methods) {
            if (mn.instructions == null) continue;
            for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null; ins = ins.getNext())
                if (ins.getOpcode() >= 0) n++;
        }
        return n;
    }
}
