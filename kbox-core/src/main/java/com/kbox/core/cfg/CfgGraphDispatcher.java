package com.kbox.core.cfg;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Whole-method CFG edge dispatcher ("witnessed state graph").
 *
 * <p>Every original basic block is relocated behind an authenticated-looking
 * edge transition. A transition writes a fresh random 64-bit state value plus
 * a source-to-target edge witness; the dispatcher folds both with a
 * per-method odd multiplier and a 32-bit lane fold before a LOOKUPSWITCH.
 * Reaching the same block from different predecessors therefore uses different
 * dispatch keys. This is structural CFG relocation, not merely an opcode or
 * key encoding change.
 *
 * <p>Conservative boundaries: no exception handlers, switches, monitors,
 * JSR/RET, constructors, unreachable blocks, or methods whose block entry
 * stack/local shapes cannot be normalized with ASM's analyzer. The transform
 * is transactional on a cloned method body and leaves the original method
 * untouched on refusal.
 */
public final class CfgGraphDispatcher {
    /** Hard upper bound on basic blocks accepted by the whole-method dispatcher. */
    public static final int MAX_BLOCKS = 96;
    private CfgGraphDispatcher() {}

    private static final int INIT_NONE = 0;
    private static final int INIT_INT = 1;
    private static final int INIT_LONG = 2;
    private static final int INIT_FLOAT = 3;
    private static final int INIT_DOUBLE = 4;
    private static final int INIT_NULL = 5;

    public static boolean rewrite(MethodNode mn, Random rng, int maxBlocks) {
        if (mn == null || mn.name == null || mn.name.startsWith("<") || rng == null || maxBlocks < 2) return false;
        if ((mn.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) != 0) return false;
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return false;
        CfgGraph graph = CfgGraph.analyze(mn);
        List<CfgBasicBlock> blocks = graph.blocks;
        int n = blocks.size();
        if (n < 2 || n > maxBlocks) return false;
        if (graph.reachable().size() != n) return false;
        for (CfgBasicBlock b : blocks) {
            boolean hasExec = false;
            for (AbstractInsnNode ins : b.instructions) {
                int op = ins.getOpcode();
                if (op >= 0) hasExec = true;
                if (op == Opcodes.JSR || op == Opcodes.RET
                        || op == Opcodes.MONITORENTER || op == Opcodes.MONITOREXIT
                        || op == Opcodes.TABLESWITCH || op == Opcodes.LOOKUPSWITCH) return false;
                if (ins instanceof TableSwitchInsnNode || ins instanceof LookupSwitchInsnNode) return false;
            }
            if (!hasExec) return false;
        }

        Map<AbstractInsnNode, Frame<BasicValue>> frames = analyzeFrames(mn);
        if (frames == null) return false;
        int firstFree = firstFreeLocal(mn);
        int[] initPlan = new int[Math.max(0, mn.maxLocals)];
        for (CfgBasicBlock b : blocks) {
            AbstractInsnNode first = firstExecutable(b);
            Frame<BasicValue> f = first == null ? null : frames.get(first);
            if (f == null || f.getStackSize() != 0) return false;
            for (int s = firstFree; s < initPlan.length; s++) {
                BasicValue v = s < f.getLocals() ? f.getLocal(s) : null;
                if (v == null || v == BasicValue.UNINITIALIZED_VALUE) continue;
                if (v == BasicValue.RETURNADDRESS_VALUE) return false;
                int want;
                if (v == BasicValue.INT_VALUE) want = INIT_INT;
                else if (v == BasicValue.LONG_VALUE) want = INIT_LONG;
                else if (v == BasicValue.FLOAT_VALUE) want = INIT_FLOAT;
                else if (v == BasicValue.DOUBLE_VALUE) want = INIT_DOUBLE;
                else want = INIT_NULL;
                if (initPlan[s] != INIT_NONE && initPlan[s] != want) return false;
                initPlan[s] = want;
            }
        }
        for (int s = 0; s + 1 < initPlan.length; s++) {
            if ((initPlan[s] == INIT_LONG || initPlan[s] == INIT_DOUBLE)
                    && initPlan[s + 1] != INIT_NONE) return false;
        }

        // Locate real labels per block.  CfgGraph.analyze may synthesize a
        // placeholder for an unlabeled leader (e.g. a method with no original
        // label nodes), so resolve targets from the instruction lists instead.
        Map<LabelNode, Integer> labelToBlock = new IdentityHashMap<LabelNode, Integer>();
        for (int i = 0; i < n; i++) {
            for (AbstractInsnNode ins : blocks.get(i).instructions) {
                if (ins instanceof LabelNode) { labelToBlock.put((LabelNode) ins, i); break; }
            }
        }
        // A jump target must resolve to the first instruction of its block;
        // a label appearing in the middle of a block would be a CFG leader in
        // CfgGraph, so only accept labels that are block entries.
        for (int i = 0; i < n; i++) {
            CfgBasicBlock b = blocks.get(i);
            for (AbstractInsnNode ins : b.instructions) {
                if (!(ins instanceof JumpInsnNode)) continue;
                if (!labelToBlock.containsKey(((JumpInsnNode) ins).label)) return false;
            }
        }

        int[][] targets = new int[n][];
        int[] kind = new int[n]; // 0 fallthrough/return, 1 goto, 2 conditional
        for (int i = 0; i < n; i++) {
            CfgBasicBlock b = blocks.get(i);
            AbstractInsnNode last = lastExecutable(b);
            if (last == null) return false;
            int op = last.getOpcode();
            if (op == Opcodes.GOTO) {
                Integer t = targetBlock((JumpInsnNode) last, labelToBlock, i, n, blocks);
                if (t == null) return false;
                kind[i] = 1; targets[i] = new int[]{t};
            } else if (last instanceof JumpInsnNode) {
                Integer t = targetBlock((JumpInsnNode) last, labelToBlock, i, n, blocks);
                if (t == null || i + 1 >= n) return false;
                kind[i] = 2; targets[i] = new int[]{t, i + 1};
            } else if (isExit(op)) {
                kind[i] = 0; targets[i] = new int[0];
            } else {
                if (i + 1 >= n) return false;
                kind[i] = 0; targets[i] = new int[]{i + 1};
            }
        }

        long c1 = rng.nextLong() | 1L;
        if (c1 == 1L || c1 == -1L) c1 = 0x9E3779B97F4A7C15L;
        long[] state = new long[n];
        long[][] edge = new long[n][n];
        long entryWitness;
        Map<Integer, Integer> keys = null;
        for (int attempt = 0; attempt < 64; attempt++) {
            for (int i = 0; i < n; i++) state[i] = rng.nextLong();
            entryWitness = rng.nextLong();
            for (int i = 0; i < n; i++) {
                for (int t : targets[i]) {
                    if (edge[i][t] == 0L) edge[i][t] = rng.nextLong();
                }
            }
            keys = new HashMap<Integer, Integer>();
            boolean ok = true;
            if (!keys.containsKey(fold(state[0] ^ entryWitness, c1))) keys.put(fold(state[0] ^ entryWitness, c1), 0); else ok = false;
            for (int i = 0; i < n && ok; i++) {
                for (int t : targets[i]) {
                    int k = fold(state[t] ^ edge[i][t], c1);
                    if (keys.containsKey(k)) { ok = false; break; }
                    keys.put(k, t);
                }
            }
            if (ok) return commit(mn, blocks, kind, targets, state, edge, entryWitness, c1, keys, initPlan, rng);
            // Reset edge array for a fresh assignment on retry.
            for (int i = 0; i < n; i++) java.util.Arrays.fill(edge[i], 0L);
        }
        return false;
    }

    private static int fold(long v, long c1) {
        long x = v * c1;
        return (int)(x ^ (x >>> 32));
    }

    private static boolean commit(MethodNode mn, List<CfgBasicBlock> blocks, int[] kind, int[][] targets,
                                  long[] state, long[][] edge, long entryWitness, long c1,
                                  Map<Integer, Integer> keys, int[] initPlan, Random rng) {
        int n = blocks.size();
        int slotS = mn.maxLocals;
        int slotE = mn.maxLocals + 2;
        int maxLocals = mn.maxLocals + 4;
        LabelNode dispatch = new LabelNode();
        LabelNode bad = new LabelNode();
        LabelNode[] blockLabel = new LabelNode[n];
        for (int i = 0; i < n; i++) blockLabel[i] = new LabelNode();

        InsnList out = new InsnList();
        emitLocalInits(out, initPlan);
        pushLong(out, state[0]);
        out.add(new VarInsnNode(Opcodes.LSTORE, slotS));
        pushLong(out, entryWitness);
        out.add(new VarInsnNode(Opcodes.LSTORE, slotE));
        out.add(new JumpInsnNode(Opcodes.GOTO, dispatch));

        out.add(dispatch);
        out.add(new VarInsnNode(Opcodes.LLOAD, slotS));
        out.add(new VarInsnNode(Opcodes.LLOAD, slotE));
        out.add(new InsnNode(Opcodes.LXOR));
        pushLong(out, c1);
        out.add(new InsnNode(Opcodes.LMUL));
        out.add(new InsnNode(Opcodes.DUP2));
        pushInt(out, 32);
        out.add(new InsnNode(Opcodes.LUSHR));
        out.add(new InsnNode(Opcodes.LXOR));
        out.add(new InsnNode(Opcodes.L2I));
        int[] sortedKeys = new int[keys.size()];
        int ki = 0;
        for (Integer k : keys.keySet()) sortedKeys[ki++] = k.intValue();
        java.util.Arrays.sort(sortedKeys);
        LabelNode[] caseLabels = new LabelNode[sortedKeys.length];
        for (int i = 0; i < sortedKeys.length; i++) caseLabels[i] = blockLabel[keys.get(sortedKeys[i])];
        out.add(new LookupSwitchInsnNode(bad, sortedKeys, caseLabels));

        // Opaque, deterministic physical layout: permutation independent of CFG order.
        List<Integer> order = new ArrayList<Integer>();
        for (int i = 0; i < n; i++) order.add(i);
        for (int i = n - 1; i > 0; i--) {
            int j = rng.nextInt(i + 1);
            int tmp = order.get(i); order.set(i, order.get(j)); order.set(j, tmp);
        }
        for (int oi = 0; oi < order.size(); oi++) {
            int bi = order.get(oi).intValue();
            CfgBasicBlock b = blocks.get(bi);
            AbstractInsnNode last = lastExecutable(b);
            out.add(blockLabel[bi]);
            // Clone every executable instruction before the terminating
            // instruction. Return/athrow blocks keep their original exit in
            // the kind==0 branch below; fall-through blocks keep any ordinary
            // final instruction (e.g. IINC/ISTORE) instead of dropping it.
            // Goto and conditional terminators are rebuilt explicitly, so
            // they are the only instructions intentionally omitted here.
            for (AbstractInsnNode ins : b.instructions) {
                if (ins == last) break;
                if (ins instanceof LabelNode || ins instanceof FrameNode || ins instanceof LineNumberNode) continue;
                out.add(ins.clone(new HashMap<LabelNode, LabelNode>()));
            }
            if (kind[bi] == 1) {
                // Original GOTO is replaced by an observed-state edge.
                emitTransition(out, state[targets[bi][0]], edge[bi][targets[bi][0]], slotS, slotE, dispatch);
            } else if (kind[bi] == 2) {
                JumpInsnNode j = (JumpInsnNode) last;
                LabelNode taken = new LabelNode();
                out.add(new JumpInsnNode(j.getOpcode(), taken));
                emitTransition(out, state[targets[bi][1]], edge[bi][targets[bi][1]], slotS, slotE, dispatch);
                out.add(taken);
                emitTransition(out, state[targets[bi][0]], edge[bi][targets[bi][0]], slotS, slotE, dispatch);
            } else if (isExit(last.getOpcode())) {
                // RETURN/ATHROW: preserve the terminal instruction verbatim.
                out.add(last.clone(new HashMap<LabelNode, LabelNode>()));
            } else {
                // Natural fall-through: preserve the final non-branch
                // instruction, then route to the successor through the
                // witnessed dispatcher.
                out.add(last.clone(new HashMap<LabelNode, LabelNode>()));
                emitTransition(out, state[targets[bi][0]], edge[bi][targets[bi][0]], slotS, slotE, dispatch);
            }
        }
        out.add(bad);
        // A witnessed-state miss is unreachable for a valid program, but it
        // must still fail closed if state registers are corrupted. Avoid NEW
        // here so the transformed body stays in the VMP V3 eligibility matrix.
        out.add(new InsnNode(Opcodes.ACONST_NULL));
        out.add(new InsnNode(Opcodes.ATHROW));

        mn.instructions = out;
        mn.maxLocals = maxLocals;
        mn.maxStack = Math.max(mn.maxStack, 8);
        mn.localVariables = null;
        return true;
    }

    private static void emitTransition(InsnList out, long s, long e, int slotS, int slotE, LabelNode dispatch) {
        pushLong(out, s);
        out.add(new VarInsnNode(Opcodes.LSTORE, slotS));
        pushLong(out, e);
        out.add(new VarInsnNode(Opcodes.LSTORE, slotE));
        out.add(new JumpInsnNode(Opcodes.GOTO, dispatch));
    }

    private static void emitLocalInits(InsnList out, int[] plan) {
        for (int s = 0; s < plan.length; s++) {
            switch (plan[s]) {
                case INIT_INT: out.add(new InsnNode(Opcodes.ICONST_0)); out.add(new VarInsnNode(Opcodes.ISTORE, s)); break;
                case INIT_LONG: out.add(new InsnNode(Opcodes.LCONST_0)); out.add(new VarInsnNode(Opcodes.LSTORE, s)); break;
                case INIT_FLOAT: out.add(new InsnNode(Opcodes.FCONST_0)); out.add(new VarInsnNode(Opcodes.FSTORE, s)); break;
                case INIT_DOUBLE: out.add(new InsnNode(Opcodes.DCONST_0)); out.add(new VarInsnNode(Opcodes.DSTORE, s)); break;
                case INIT_NULL: out.add(new InsnNode(Opcodes.ACONST_NULL)); out.add(new VarInsnNode(Opcodes.ASTORE, s)); break;
                default: break;
            }
        }
    }

    private static Integer targetBlock(JumpInsnNode j, Map<LabelNode, Integer> labels, int from, int n, List<CfgBasicBlock> blocks) {
        Integer t = labels.get(j.label);
        if (t == null) return null;
        return t;
    }

    private static boolean isExit(int op) {
        return op == Opcodes.RETURN || op == Opcodes.IRETURN || op == Opcodes.LRETURN
                || op == Opcodes.FRETURN || op == Opcodes.DRETURN || op == Opcodes.ARETURN || op == Opcodes.ATHROW;
    }

    private static AbstractInsnNode firstExecutable(CfgBasicBlock b) {
        for (AbstractInsnNode ins : b.instructions) if (ins.getOpcode() >= 0) return ins;
        return null;
    }

    private static AbstractInsnNode lastExecutable(CfgBasicBlock b) {
        for (int i = b.instructions.size() - 1; i >= 0; i--) {
            AbstractInsnNode ins = b.instructions.get(i);
            if (ins.getOpcode() >= 0) return ins;
        }
        return null;
    }

    private static int firstFreeLocal(MethodNode mn) {
        int n = (mn.access & Opcodes.ACC_STATIC) == 0 ? 1 : 0;
        for (Type t : Type.getArgumentTypes(mn.desc)) n += t.getSize();
        return n;
    }

    private static Map<AbstractInsnNode, Frame<BasicValue>> analyzeFrames(MethodNode mn) {
        try {
            Frame<BasicValue>[] frames = new Analyzer<BasicValue>(new BasicInterpreter()).analyze(mn.name, mn);
            Map<AbstractInsnNode, Frame<BasicValue>> out = new IdentityHashMap<AbstractInsnNode, Frame<BasicValue>>();
            int i = 0;
            for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null; ins = ins.getNext(), i++) {
                if (i < frames.length && frames[i] != null) out.put(ins, frames[i]);
            }
            return out;
        } catch (Throwable t) {
            return null;
        }
    }

    private static void pushInt(InsnList out, int v) {
        if (v >= -1 && v <= 5) out.add(new InsnNode(Opcodes.ICONST_0 + v));
        else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) out.add(new IntInsnNode(Opcodes.BIPUSH, v));
        else out.add(new IntInsnNode(Opcodes.SIPUSH, v));
    }

    private static void pushLong(InsnList out, long v) {
        out.add(new LdcInsnNode(Long.valueOf(v)));
    }
}
