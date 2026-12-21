package com.kbox.core.cfg;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * CFG-level semantic-preserving transformation ("gated block split").
 *
 * <p>A selected acyclic basic block is replaced by a runtime gate followed by
 * two independently emitted copies of the same straight-line body. A runtime
 * decision derived from the build-specific seed helper chooses exactly one arm;
 * both arms compute the same live state and converge at a join label before
 * the original successor. This is a genuine CFG rewrite (new blocks, new
 * control edges, duplicated instructions), not a dead opaque branch. It is
 * deliberately described as a gated split, not as concurrent/dual-arm
 * execution: only one arm executes for any invocation.
 *
 * <p>Conservative eligibility: no constructors, no exception handlers, no
 * monitor/return/throw/switch, one normal successor, no self-loop, and 1..12
 * bytecode instructions. The caller retains its final COMPUTE_FRAMES
 * validation and class-level rollback.
 */
public final class CfgObfuscator {
    private CfgObfuscator() {}

    public static int cloneGatedBlocks(MethodNode mn, com.kbox.core.util.DetRandom rng,
                                       int maxTransforms, String seedClass) {
        if (mn == null || mn.name == null || mn.name.startsWith("<") || maxTransforms <= 0) return 0;
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return 0;
        if (!hasOnlySupportedFlow(mn)) return 0;
        int made = 0;
        Set<String> clonedArms = new HashSet<String>();
        for (int round = 0; round < maxTransforms; round++) {
            CfgGraph g = CfgGraph.analyze(mn);
            CfgBasicBlock candidate = null;
            for (CfgBasicBlock b : g.reachable()) {
                if (!clonedArms.contains(signature(b)) && eligible(b)) { candidate = b; break; }
            }
            if (candidate == null) break;
            clonedArms.add(signature(candidate));
            if (!rewriteOne(mn, candidate, rng, seedClass)) break;
            made++;
        }
        return made;
    }

    public static int cloneGatedBlocks(MethodNode mn, com.kbox.core.util.DetRandom rng,
                                       int maxTransforms) {
        return cloneGatedBlocks(mn, rng, maxTransforms, null);
    }

    /**
     * CFG branch threading: rewrites eligible conditional branches into
     * encoded state-token assignments plus a method-local affine decoder and
     * trampoline table. Each original branch edge becomes a real CFG edge to
     * the dispatcher; the dispatcher has one outgoing edge per branch arm.
     *
     * <p>Eligibility is deliberately strict: no constructors, exception
     * tables, switch instructions, monitor operations, or JSR/RET. Under
     * these conditions the rewrite only moves control transfer, never
     * exception, synchronization, or subroutine semantics. Callers must
     * recompute StackMapTable frames (COMPUTE_FRAMES) after this pass.
     *
     * @return number of conditional branches rewritten
     */
    public static int threadBranches(MethodNode mn, com.kbox.core.util.DetRandom rng,
                                     int maxTransforms) {
        if (mn == null || mn.name == null || mn.name.startsWith("<") || rng == null || maxTransforms <= 0) return 0;
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) return 0;
        if (mn.instructions == null || mn.instructions.size() == 0) return 0;
        if ((mn.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) != 0) return 0;
        final int oldMaxLocals = mn.maxLocals;
        final int oldMaxStack = mn.maxStack;
        // The dispatcher stores an encoded state token in a new local slot.
        // In JVM bytecode a category-2 value (long/double) occupies two local
        // slots, so mn.maxLocals may not be the first free slot. Reject when
        // a trailing category-2 local would make the new int slot overlap it.
        if (trailingWideLocal(mn)) return 0;
        for (AbstractInsnNode n = mn.instructions.getFirst(); n != null; n = n.getNext()) {
            int op = n.getOpcode();
            if (op == Opcodes.JSR || op == Opcodes.RET
                    || op == Opcodes.MONITORENTER || op == Opcodes.MONITOREXIT) return 0;
            if (n instanceof TableSwitchInsnNode || n instanceof LookupSwitchInsnNode) return 0;
        }
        AbstractInsnNode[] snapshot = toArray(mn.instructions);

        // The dispatcher runs ILOAD/IMUL/IXOR/LOOKUPSWITCH and therefore has
        // a fixed stack contract. A branch may only enter it when BOTH
        // successor edges begin with an empty operand stack. This is checked
        // with ASM's dataflow analyzer before any instruction is rewritten.
        Set<AbstractInsnNode> emptyStackBranches = analyzeEmptyStackBranches(mn);
        if (emptyStackBranches == null) {
            restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
            return 0;
        }
        CfgGraph graph = CfgGraph.analyze(mn);
        if (graph.blocks.size() < 2 || graph.reachable().size() != graph.blocks.size()) {
            restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
            return 0;
        }
        for (CfgBasicBlock bb : graph.blocks) {
            for (AbstractInsnNode ins : bb.instructions) {
                if (ins instanceof TableSwitchInsnNode || ins instanceof LookupSwitchInsnNode) {
                    restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
                    return 0;
                }
            }
        }
        // Ensure every dispatcher target has a real LabelNode in the method.
        // CfgGraph creates a placeholder for a leader that has no label (for
        // example the implicit entry at instruction index 0); materialize
        // those placeholders now so LOOKUPSWITCH targets are valid ASM labels.
        for (CfgBasicBlock bb : graph.blocks) {
            if (!containsIdentity(bb.instructions, bb.entry)) {
                AbstractInsnNode anchor = null;
                for (AbstractInsnNode ins : bb.instructions) {
                    if (ins.getOpcode() >= 0) { anchor = ins; break; }
                }
                if (anchor == null) { restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack); return 0; }
                mn.instructions.insertBefore(anchor, bb.entry);
            }
        }
        graph = CfgGraph.analyze(mn);
        if (graph.blocks.size() < 2 || graph.reachable().size() != graph.blocks.size()) {
            restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
            return 0;
        }
        // Recompute eligibility against the final instruction indices (labels
        // inserted above are metadata and do not change stack shapes).
        Set<AbstractInsnNode> reverified = analyzeEmptyStackBranches(mn);
        if (reverified == null) {
            restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
            return 0;
        }
        emptyStackBranches.retainAll(reverified);
        CfgAnalysis.analyze(graph);

        Map<AbstractInsnNode, Integer> siteBlock = new IdentityHashMap<AbstractInsnNode, Integer>();
        Map<AbstractInsnNode, Integer> takenBlock = new IdentityHashMap<AbstractInsnNode, Integer>();
        Map<AbstractInsnNode, Integer> fallBlock = new IdentityHashMap<AbstractInsnNode, Integer>();
        for (int bi = 0; bi < graph.blocks.size(); bi++) {
            CfgBasicBlock b = graph.blocks.get(bi);
            AbstractInsnNode last = null;
            for (AbstractInsnNode ins : b.instructions) if (ins.getOpcode() >= 0) last = ins;
            if (!(last instanceof JumpInsnNode) || !isConditional(last.getOpcode())) continue;
            if (!emptyStackBranches.contains(last)) continue;
            int tb = blockIdAt(graph, ((JumpInsnNode) last).label);
            if (tb < 0) { restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack); return 0; }
            Integer fb = fallThroughBlock(graph, b, bi);
            if (fb == null) { restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack); return 0; }
            siteBlock.put(last, Integer.valueOf(b.id));
            takenBlock.put(last, Integer.valueOf(tb));
            fallBlock.put(last, fb);
        }
        List<JumpInsnNode> sites = new ArrayList<JumpInsnNode>();
        for (AbstractInsnNode n = mn.instructions.getFirst(); n != null; n = n.getNext()) {
            if (siteBlock.containsKey(n) && sites.size() < Math.min(maxTransforms, 64)) {
                sites.add((JumpInsnNode) n);
            }
        }
        if (sites.isEmpty()) {
            restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
            return 0;
        }
        int total = graph.blocks.size();
        // Only blocks actually referenced by a threaded branch become
        // dispatcher targets. Every such block must have an empty operand
        // stack at entry; otherwise a LOOKUPSWITCH edge (which always starts
        // with the switch key popped) would produce invalid frames.
        int[] entryStacks = analyzeBlockEntryStacks(mn, graph);
        if (entryStacks == null) {
            restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
            return 0;
        }
        Set<Integer> dispatchIds = new HashSet<Integer>();
        for (JumpInsnNode j : sites) {
            Integer tk = takenBlock.get(j), fk = fallBlock.get(j);
            if (tk == null || fk == null) {
                restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
                return 0;
            }
            dispatchIds.add(tk);
            dispatchIds.add(fk);
        }
        for (Integer id : dispatchIds) {
            if (id.intValue() < 0 || id.intValue() >= total || entryStacks[id.intValue()] != 0) {
                restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
                return 0;
            }
        }
        // A branch may only be threaded when every local slot that is live in
        // the method already has a concrete type at the branch point. Extra
        // dispatcher state slots are initialized with int and would otherwise
        // collide with a wider local that is still uninitialized/TOP here.
        // This is a whole-frame conservative gate.
        Set<Integer> liveLocals = gatherLiveLocals(mn);
        if (liveLocals == null) {
            restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
            return 0;
        }
        final int oldMaxLocalsBefore = mn.maxLocals;
        int slot = mn.maxLocals;
        // One int state slot is allocated for this pass. Update maxLocals
        // BEFORE analyzing/inserting the entry initializer so the dataflow
        // analyzer sees the new local as defined rather than inexistent.
        mn.maxLocals = mn.maxLocals + 1;
        AbstractInsnNode entryFirstExec = null;
        for (CfgBasicBlock entryBlock : graph.blocks) {
            for (AbstractInsnNode ins : entryBlock.instructions) {
                if (ins.getOpcode() >= 0) { entryFirstExec = ins; break; }
            }
            if (entryFirstExec != null) break;
        }
        if (entryFirstExec == null) { restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack); return 0; }
        mn.instructions.insertBefore(entryFirstExec, new InsnNode(Opcodes.ICONST_0));
        mn.instructions.insertBefore(entryFirstExec, new VarInsnNode(Opcodes.ISTORE, slot));

        // Per-block random state/key tables are shared by every dispatcher.
        int[] state = new int[total];
        int[] key = new int[total];
        Set<Integer> used = new HashSet<Integer>();
        for (int id = 0; id < total; id++) {
            int k;
            do { k = rng.nextInt(); } while (k == 0 || !used.add(Integer.valueOf(k)));
            key[id] = k;
            state[id] = rng.nextInt();
        }
        // Single-site policy (correctness-first): the dispatcher entry merges
        // all incoming state edges into one join. While multiple sites can be
        // made to verify locally, any two dispatcher edges that re-enter a
        // shared original CFG block force a frame merge between the original
        // path and the dispatcher path (observed as TOP locals on enhanced
        // loops and nested ternaries). Threading exactly one eligible branch
        // per method keeps the optimization real while guaranteeing that every
        // remaining original edge keeps its original stack/local frame.
        JumpInsnNode chosen = null;
        for (JumpInsnNode candidate : sites) {
            if (branchFrameHasConcreteLiveLocals(mn, candidate, graph, liveLocals)) {
                chosen = candidate;
                break;
            }
        }
        if (chosen == null) {
            restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
            return 0;
        }
        int takenId = takenBlock.get(chosen).intValue();
        int fallId = fallBlock.get(chosen).intValue();
        if (takenId < 0 || takenId >= total || fallId < 0 || fallId >= total
                || entryStacks[takenId] != 0 || entryStacks[fallId] != 0
                || takenId == fallId) {
            restoreSnapshot(mn, snapshot, oldMaxLocals, oldMaxStack);
            return 0;
        }
        int mult = rng.nextInt() | 1;
        if (mult == 1) mult = 0x45D9F3B;
        int mask = rng.nextInt() | 1;
        int inverse = modInverse(mult);
        // The dispatcher computes (encoded * mult) ^ mask, so its switch
        // discriminant is state ^ key. Ensure the two targets are distinct.
        int swTaken, swFall;
        do {
            swTaken = state[takenId] ^ key[takenId];
            swFall = state[fallId] ^ key[fallId];
            if (swTaken == swFall) key[fallId] = rng.nextInt();
        } while (swTaken == swFall);
        int[] lookupKeys = new int[]{swTaken, swFall};
        LabelNode[] lookupLabels = new LabelNode[]{graph.blocks.get(takenId).entry, graph.blocks.get(fallId).entry};
        if (swFall < swTaken) {
            int tmp = lookupKeys[0]; lookupKeys[0] = lookupKeys[1]; lookupKeys[1] = tmp;
            LabelNode tl = lookupLabels[0]; lookupLabels[0] = lookupLabels[1]; lookupLabels[1] = tl;
        }
        LabelNode dispatcherLabel = new LabelNode();
        LabelNode bad = new LabelNode();
        InsnList tail = new InsnList();
        tail.add(dispatcherLabel);
        tail.add(new VarInsnNode(Opcodes.ILOAD, slot));
        tail.add(new org.objectweb.asm.tree.LdcInsnNode(Integer.valueOf(mult)));
        tail.add(new InsnNode(Opcodes.IMUL));
        tail.add(new org.objectweb.asm.tree.LdcInsnNode(Integer.valueOf(mask)));
        tail.add(new InsnNode(Opcodes.IXOR));
        tail.add(new LookupSwitchInsnNode(bad, lookupKeys, lookupLabels));
        tail.add(bad);
        // Fail closed without allocating a throwable through NEW: VMP V3 can
        // translate ACONST_NULL+ATHROW, and a corrupted state should never
        // instantiate an attacker-useful exception object.
        tail.add(new InsnNode(Opcodes.ACONST_NULL));
        tail.add(new InsnNode(Opcodes.ATHROW));
        mn.instructions.add(tail);
        mn.maxStack = Math.max(mn.maxStack, 2);
        int encTaken = (state[takenId] ^ key[takenId] ^ mask) * inverse;
        int encFall = (state[fallId] ^ key[fallId] ^ mask) * inverse;
        LabelNode setTaken = new LabelNode();
        LabelNode setFall = new LabelNode();
        InsnList rep = new InsnList();
        rep.add(new JumpInsnNode(chosen.getOpcode(), setTaken));
        rep.add(new JumpInsnNode(Opcodes.GOTO, setFall));
        rep.add(setTaken);
        rep.add(new org.objectweb.asm.tree.LdcInsnNode(Integer.valueOf(encTaken)));
        rep.add(new VarInsnNode(Opcodes.ISTORE, slot));
        rep.add(new JumpInsnNode(Opcodes.GOTO, dispatcherLabel));
        rep.add(setFall);
        rep.add(new org.objectweb.asm.tree.LdcInsnNode(Integer.valueOf(encFall)));
        rep.add(new VarInsnNode(Opcodes.ISTORE, slot));
        rep.add(new JumpInsnNode(Opcodes.GOTO, dispatcherLabel));
        mn.instructions.insertBefore(chosen, rep);
        mn.instructions.remove(chosen);
        return 1;
    }

    /**
     * Builds a deterministic signature of the concrete local-variable types
     * (not their names) in the dataflow frame just before {@code branchIndex}.
     * Sites with different signatures are separated into independent
     * dispatchers so the dispatcher join never merges incompatible frames
     * (e.g. an initialized int vs TOP on an uninitialized loop edge).
     */
    private static String siteFrameSignature(MethodNode mn, int branchIndex, CfgBasicBlock b) {
        try {
            Frame<BasicValue>[] frames = new Analyzer<BasicValue>(new BasicInterpreter()).analyze(mn.name, mn);
            if (branchIndex < 0 || branchIndex >= frames.length || frames[branchIndex] == null) return null;
            Frame<BasicValue> f = frames[branchIndex];
            StringBuilder sb = new StringBuilder();
            sb.append("stack=").append(f.getStackSize()).append('|');
            for (int i = 0; i < f.getLocals(); i++) {
                BasicValue v = f.getLocal(i);
                String t;
                if (v == null || v == BasicValue.UNINITIALIZED_VALUE) t = "U";
                else if (v == BasicValue.INT_VALUE) t = "I";
                else if (v == BasicValue.LONG_VALUE) t = "J";
                else if (v == BasicValue.FLOAT_VALUE) t = "F";
                else if (v == BasicValue.DOUBLE_VALUE) t = "D";
                else if (v == BasicValue.REFERENCE_VALUE) t = "R";
                else t = "O";
                sb.append(t);
            }
            return sb.toString();
        } catch (AnalyzerException e) {
            return null;
        }
    }

    private static Set<Integer> gatherLiveLocals(MethodNode mn) {
        Set<Integer> live = new HashSet<Integer>();
        for (org.objectweb.asm.tree.LocalVariableNode lv : mn.localVariables) {
            if (lv.index >= 0) live.add(Integer.valueOf(lv.index));
        }
        for (AbstractInsnNode n = mn.instructions.getFirst(); n != null; n = n.getNext()) {
            if (!(n instanceof VarInsnNode)) continue;
            VarInsnNode v = (VarInsnNode) n;
            boolean wide = n.getOpcode() == Opcodes.LLOAD || n.getOpcode() == Opcodes.DLOAD
                    || n.getOpcode() == Opcodes.LSTORE || n.getOpcode() == Opcodes.DSTORE;
            live.add(Integer.valueOf(v.var));
            if (wide) live.add(Integer.valueOf(v.var + 1));
        }
        return live;
    }

    private static boolean branchFrameHasConcreteLiveLocals(MethodNode mn, JumpInsnNode j,
                                                            CfgGraph graph, Set<Integer> liveLocals) {
        try {
            Frame<BasicValue>[] frames = new Analyzer<BasicValue>(new BasicInterpreter()).analyze(mn.name, mn);
            int idx = mn.instructions.indexOf(j);
            if (idx < 0 || idx >= frames.length || frames[idx] == null) return false;
            Frame<BasicValue> f = frames[idx];
            for (Integer slotBox : liveLocals) {
                int slot = slotBox.intValue();
                if (slot < 0 || slot >= f.getLocals()) continue;
                BasicValue v = f.getLocal(slot);
                if (v == null || v == BasicValue.UNINITIALIZED_VALUE) return false;
            }
            return true;
        } catch (AnalyzerException e) {
            return false;
        }
    }

    /**
     * Computes operand-stack depth at every CFG block entry using ASM's
     * dataflow analyzer. Returns {@code null} if analysis fails or any block
     * entry cannot be resolved, in which case the caller must fail closed.
     */
    private static int[] analyzeBlockEntryStacks(MethodNode mn, CfgGraph graph) {
        try {
            Frame<BasicValue>[] frames = new Analyzer<BasicValue>(new BasicInterpreter()).analyze(mn.name, mn);
            int[] depths = new int[graph.blocks.size()];
            for (int i = 0; i < graph.blocks.size(); i++) {
                CfgBasicBlock b = graph.blocks.get(i);
                int idx = mn.instructions.indexOf(b.entry);
                if (idx < 0 && b.instructions != null) {
                    for (AbstractInsnNode ins : b.instructions) {
                        if (ins.getOpcode() >= 0) { idx = mn.instructions.indexOf(ins); break; }
                    }
                }
                if (idx < 0 || idx >= frames.length || frames[idx] == null) return null;
                depths[i] = frames[idx].getStackSize();
            }
            return depths;
        } catch (AnalyzerException e) {
            return null;
        }
    }

    /**
     * Returns conditional branch instructions whose taken and fall-through
     * successor edges both start with operand stack depth zero, or
     * {@code null} when the method cannot be analyzed safely.
     */
    private static Set<AbstractInsnNode> analyzeEmptyStackBranches(MethodNode mn) {
        try {
            Frame<BasicValue>[] frames = new Analyzer<BasicValue>(new BasicInterpreter()).analyze(mn.name, mn);
            Set<AbstractInsnNode> safe = new HashSet<AbstractInsnNode>();
            for (AbstractInsnNode n = mn.instructions.getFirst(); n != null; n = n.getNext()) {
                if (!(n instanceof JumpInsnNode) || !isConditional(n.getOpcode())) continue;
                int index = mn.instructions.indexOf(n);
                if (index < 0 || index >= frames.length || frames[index] == null) continue;
                int consumed = ((n.getOpcode() >= Opcodes.IFEQ && n.getOpcode() <= Opcodes.IFLE)
                        || n.getOpcode() == Opcodes.IFNULL || n.getOpcode() == Opcodes.IFNONNULL) ? 1 : 2;
                if (frames[index].getStackSize() - consumed != 0) continue;
                int next = nextExecutableIndex(mn.instructions, index + 1);
                int target = mn.instructions.indexOf(((JumpInsnNode) n).label);
                boolean fallbackEmpty = next >= 0 && next < frames.length && frames[next] != null
                        && frames[next].getStackSize() == 0;
                boolean targetEmpty = target >= 0 && target < frames.length && frames[target] != null
                        && frames[target].getStackSize() == 0;
                if (fallbackEmpty && targetEmpty) safe.add(n);
            }
            return safe;
        } catch (AnalyzerException e) {
            return null;
        }
    }

    private static int nextExecutableIndex(InsnList instructions, int fromIndex) {
        int i = fromIndex;
        for (AbstractInsnNode n = fromIndex < instructions.size() ? instructions.get(fromIndex) : null;
             n != null; n = n.getNext(), i++) {
            if (n.getOpcode() >= 0) return i;
        }
        return -1;
    }

    private static boolean trailingWideLocal(MethodNode mn) {
        // Conservative: if the declared maxLocals exceeds the number of
        // argument slots, assume the last declared local may be wide unless
        // all local-variable descriptors prove otherwise. The caller can then
        // safely skip this method rather than risk slot aliasing.
        int argSlots = (mn.access & Opcodes.ACC_STATIC) == 0 ? 1 : 0;
        for (org.objectweb.asm.Type t : org.objectweb.asm.Type.getArgumentTypes(mn.desc)) argSlots += t.getSize();
        return mn.maxLocals > argSlots && ((mn.maxLocals - argSlots) >= 2)
                && hasWideLocalDescriptor(mn, mn.maxLocals - 2);
    }

    private static boolean hasWideLocalDescriptor(MethodNode mn, int slot) {
        if (mn.localVariables == null) return true; // cannot prove it is narrow
        for (org.objectweb.asm.tree.LocalVariableNode lv : mn.localVariables) {
            if (lv.index == slot) {
                org.objectweb.asm.Type t = org.objectweb.asm.Type.getType(lv.desc);
                return t.getSize() == 2;
            }
        }
        return false;
    }

    private static AbstractInsnNode[] toArray(InsnList list) {
        List<AbstractInsnNode> out = new ArrayList<AbstractInsnNode>();
        for (AbstractInsnNode n = list.getFirst(); n != null; n = n.getNext()) out.add(n);
        return out.toArray(new AbstractInsnNode[0]);
    }

    private static void restoreSnapshot(MethodNode mn, AbstractInsnNode[] snapshot,
                                        int oldMaxLocals, int oldMaxStack) {
        while (mn.instructions.size() > 0) mn.instructions.remove(mn.instructions.getFirst());
        for (AbstractInsnNode n : snapshot) mn.instructions.add(n);
        mn.maxLocals = oldMaxLocals;
        mn.maxStack = oldMaxStack;
    }

    private static boolean containsIdentity(List<AbstractInsnNode> list, AbstractInsnNode target) {
        for (AbstractInsnNode n : list) if (n == target) return true;
        return false;
    }

    private static int blockIdAt(CfgGraph graph, LabelNode label) {
        for (CfgBasicBlock b : graph.blocks) if (b.entry == label) return b.id;
        return -1;
    }

    /**
     * Resolves the block entered when a conditional branch falls through.
     * Usually this is the next block id, but a block may have a terminal
     * instruction with only metadata nodes after it, and an explicitly
     * fall-through label can be the next real entry. Requiring a normal CFG
     * edge keeps this conservative for every unusual layout.
     */
    private static Integer fallThroughBlock(CfgGraph graph, CfgBasicBlock b, int bi) {
        if (bi + 1 < graph.blocks.size()) {
            CfgBasicBlock next = graph.blocks.get(bi + 1);
            if (b.successors.contains(next)) return Integer.valueOf(next.id);
        }
        for (CfgBasicBlock succ : b.successors) {
            if (succ != null) {
                // A conditional block normally has exactly two normal edges.
                // If a transform produced more, refuse rather than guessing.
                int normal = 0;
                for (CfgBasicBlock s : b.successors) if (s != null) normal++;
                if (normal == 1 && succ.id > b.id) return Integer.valueOf(succ.id);
            }
        }
        return null;
    }

    private static int modInverse(int odd) {
        int x = odd;
        x *= 2 - odd * x;
        x *= 2 - odd * x;
        x *= 2 - odd * x;
        x *= 2 - odd * x;
        x *= 2 - odd * x;
        return x;
    }
    private static int slotFor(Map<LabelNode, Integer> byTarget, List<LabelNode> slotLabels,
                               Map<LabelNode, LabelNode> slotTargets, LabelNode target) {
        Integer old = byTarget.get(target);
        if (old != null) return old.intValue();
        int id = slotLabels.size();
        byTarget.put(target, id);
        LabelNode caseLabel = new LabelNode();
        slotLabels.add(caseLabel);
        slotTargets.put(caseLabel, target);
        return id;
    }

    private static boolean isConditional(int op) {
        return op == Opcodes.IFEQ || op == Opcodes.IFNE || op == Opcodes.IFLT
                || op == Opcodes.IFGE || op == Opcodes.IFGT || op == Opcodes.IFLE
                || op == Opcodes.IF_ICMPEQ || op == Opcodes.IF_ICMPNE
                || op == Opcodes.IF_ICMPLT || op == Opcodes.IF_ICMPGE
                || op == Opcodes.IF_ICMPGT || op == Opcodes.IF_ICMPLE
                || op == Opcodes.IF_ACMPEQ || op == Opcodes.IF_ACMPNE
                || op == Opcodes.IFNULL || op == Opcodes.IFNONNULL;
    }

    private static void pushInt(InsnList out, int v) {
        if (v >= -1 && v <= 5) out.add(new InsnNode(Opcodes.ICONST_0 + v));
        else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) out.add(new IntInsnNode(Opcodes.BIPUSH, v));
        else out.add(new IntInsnNode(Opcodes.SIPUSH, v));
    }

    private static boolean eligible(CfgBasicBlock b) {
        if (b.isEntry()) return false;
        if (!b.exceptionSuccessors.isEmpty()) return false;
        if (b.successors.size() > 1) return false;
        if (b.predecessors.isEmpty()) return false;
        for (CfgBasicBlock p : b.predecessors) if (p == b) return false;
        int ops = 0;
        for (AbstractInsnNode n : b.instructions) {
            int op = n.getOpcode();
            if (op >= 0) ops++;
            if (n instanceof LookupSwitchInsnNode || n instanceof TableSwitchInsnNode) return false;
            if (op == Opcodes.JSR || op == Opcodes.RET
                    || op == Opcodes.MONITORENTER || op == Opcodes.MONITOREXIT
                    || op == Opcodes.RETURN || op == Opcodes.IRETURN || op == Opcodes.LRETURN
                    || op == Opcodes.FRETURN || op == Opcodes.DRETURN || op == Opcodes.ARETURN
                    || op == Opcodes.ATHROW) return false;
        }
        return ops >= 1 && ops <= 12;
    }

    private static String signature(CfgBasicBlock b) {
        StringBuilder sb = new StringBuilder();
        for (AbstractInsnNode n : b.instructions) {
            if (n.getOpcode() >= 0) sb.append(n.getOpcode()).append(',');
            if (n instanceof InsnNode && n.getOpcode() == Opcodes.ICONST_0) sb.append('0');
        }
        return sb.toString();
    }

    private static boolean hasOnlySupportedFlow(MethodNode mn) {
        for (AbstractInsnNode n = mn.instructions.getFirst(); n != null; n = n.getNext()) {
            int op = n.getOpcode();
            if (op == Opcodes.JSR || op == Opcodes.RET) return false;
        }
        return true;
    }

    private static boolean rewriteOne(MethodNode mn, CfgBasicBlock b,
                                      com.kbox.core.util.DetRandom rng, String seedClass) {
        if (b.instructions.isEmpty()) return false;
        AbstractInsnNode last = b.instructions.get(b.instructions.size() - 1);
        AbstractInsnNode afterLast = last.getNext();

        // Gate is inserted before the first executable instruction. Any entry
        // label / frame / line node remains ahead of it so incoming edges still
        // resolve to the gate start.
        AbstractInsnNode firstExec = null;
        for (AbstractInsnNode n : b.instructions) {
            if (n.getOpcode() >= 0) { firstExec = n; break; }
        }
        if (firstExec == null) return false;

        LabelNode chooseB = new LabelNode();
        LabelNode join = new LabelNode();
        InsnList gate = new InsnList();
        if (seedClass != null) {
            // Runtime selector derived from nanoTime mixed with a random
            // per-site constant: both arms are genuinely reachable across
            // invocations (no compile-time or runtime constant fold). Both
            // arms execute the same straight-line body and converge at join.
            int k = rng.nextInt(1, 0x7fffffff);
            gate.add(new org.objectweb.asm.tree.LdcInsnNode(k));
            gate.add(new MethodInsnNode(Opcodes.INVOKESTATIC, seedClass, "mix", "(I)I", false));
            gate.add(new MethodInsnNode(Opcodes.INVOKESTATIC, seedClass, "now", "()I", false));
            gate.add(new InsnNode(Opcodes.IXOR));
            int mask = rng.nextInt(1, 0xff);
            gate.add(new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, mask));
            gate.add(new InsnNode(Opcodes.IAND));
            gate.add(new JumpInsnNode(Opcodes.IFEQ, chooseB));
        } else {
            gate.add(new TypeInsnNode(Opcodes.NEW, "java/lang/Object"));
            gate.add(new InsnNode(Opcodes.DUP));
            gate.add(new MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false));
            gate.add(new MethodInsnNode(Opcodes.INVOKESTATIC, "java/lang/System",
                    "identityHashCode", "(Ljava/lang/Object;)I", false));
            gate.add(new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, rng.nextInt(1, 30)));
            gate.add(new InsnNode(Opcodes.IAND));
            gate.add(new JumpInsnNode(Opcodes.IFEQ, chooseB));
        }
        mn.instructions.insertBefore(firstExec, gate);

        // Clone labels defined inside the block into fresh labels. References
        // to labels outside the block must keep the original target (notably
        // loop back edges and conditional branch targets); otherwise the clone
        // would jump into an undefined label or silently change its successor.
        Map<LabelNode, LabelNode> internalLabels = new HashMap<LabelNode, LabelNode>();
        for (AbstractInsnNode n : b.instructions) {
            if (n instanceof LabelNode) internalLabels.put((LabelNode) n, new LabelNode());
        }
        List<AbstractInsnNode> clone = new ArrayList<AbstractInsnNode>();
        for (AbstractInsnNode n : b.instructions) {
            if (n instanceof LabelNode) {
                clone.add(internalLabels.get((LabelNode) n));
            } else if (n instanceof FrameNode || n instanceof LineNumberNode) {
                continue;
            } else if (n instanceof JumpInsnNode) {
                JumpInsnNode j = (JumpInsnNode) n;
                LabelNode target = internalLabels.get(j.label);
                clone.add(new JumpInsnNode(j.getOpcode(), target != null ? target : j.label));
            } else if (n instanceof TableSwitchInsnNode) {
                return false;
            } else if (n instanceof LookupSwitchInsnNode) {
                return false;
            } else {
                // Non-branch instructions carry no LabelNode references. Use a
                // fresh map so ASM never mutates the internal label map.
                clone.add(n.clone(new HashMap<LabelNode, LabelNode>()));
            }
        }
        if (clone.isEmpty()) return false;

        InsnList tail = new InsnList();
        if (last.getOpcode() != Opcodes.GOTO) {
            tail.add(new JumpInsnNode(Opcodes.GOTO, join));
        }
        tail.add(chooseB);
        for (AbstractInsnNode n : clone) tail.add(n);
        tail.add(join);
        if (afterLast == null) mn.instructions.add(tail);
        else mn.instructions.insertBefore(afterLast, tail);
        return true;
    }
}