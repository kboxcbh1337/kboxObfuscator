package com.kbox.core.cfg;

import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.LabelNode;
import java.util.Collections;
import org.objectweb.asm.tree.TableSwitchInsnNode;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Whole-method CFG with normal and exceptional edges, built from ASM instructions. */
public final class CfgGraph {
    public final MethodNode method;
    public final List<CfgBasicBlock> blocks;
    public final int instructionCount;

    private CfgGraph(MethodNode method, List<CfgBasicBlock> blocks, int instructionCount) {
        this.method = method;
        this.blocks = blocks;
        this.instructionCount = instructionCount;
    }

    public static CfgGraph analyze(MethodNode mn) {
        if (mn == null || mn.instructions == null) return new CfgGraph(mn, new ArrayList<>(), 0);
        List<AbstractInsnNode> insns = new ArrayList<>(mn.instructions.size());
        Map<AbstractInsnNode, Integer> index = new IdentityHashMap<>();
        Map<LabelNode, Integer> labelIndex = new HashMap<>();
        for (AbstractInsnNode n = mn.instructions.getFirst(); n != null; n = n.getNext()) {
            int i = insns.size();
            insns.add(n);
            index.put(n, i);
            if (n instanceof LabelNode) labelIndex.put((LabelNode) n, i);
        }
        if (insns.isEmpty()) return new CfgGraph(mn, new ArrayList<>(), 0);

        Set<Integer> leaders = new HashSet<>();
        leaders.add(0);
        leaders.add(insns.size());
        for (org.objectweb.asm.tree.TryCatchBlockNode t : mn.tryCatchBlocks) {
            Integer s = labelIndex.get(t.start), e = labelIndex.get(t.end), h = labelIndex.get(t.handler);
            if (s != null) leaders.add(s);
            if (e != null) leaders.add(e);
            if (h != null) leaders.add(h);
        }
        for (int i = 0; i < insns.size(); i++) {
            AbstractInsnNode n = insns.get(i);
            if (n instanceof JumpInsnNode) {
                Integer t = labelIndex.get(((JumpInsnNode) n).label);
                if (t != null) leaders.add(t);
                if (n.getOpcode() != org.objectweb.asm.Opcodes.GOTO) leaders.add(i + 1);
                if (n.getOpcode() == org.objectweb.asm.Opcodes.GOTO) leaders.add(i + 1);
            } else if (n instanceof TableSwitchInsnNode) {
                TableSwitchInsnNode sw = (TableSwitchInsnNode) n;
                addLeader(leaders, labelIndex.get(sw.dflt));
                for (org.objectweb.asm.tree.LabelNode l : sw.labels) addLeader(leaders, labelIndex.get(l));
                leaders.add(i + 1);
            } else if (n instanceof LookupSwitchInsnNode) {
                LookupSwitchInsnNode sw = (LookupSwitchInsnNode) n;
                addLeader(leaders, labelIndex.get(sw.dflt));
                for (org.objectweb.asm.tree.LabelNode l : sw.labels) addLeader(leaders, labelIndex.get(l));
                leaders.add(i + 1);
            }
        }

        List<Integer> starts = new ArrayList<>(leaders);
        java.util.Collections.sort(starts);
        List<CfgBasicBlock> blocks = new ArrayList<>();
        Map<Integer, CfgBasicBlock> byStart = new HashMap<>();
        for (int k = 0; k < starts.size() - 1; k++) {
            int s = starts.get(k), e = starts.get(k + 1);
            if (s >= insns.size() || s >= e) continue;
            LabelNode entry = null;
            for (int i = s; i < e; i++) {
                AbstractInsnNode n = insns.get(i);
                if (n instanceof LabelNode) { entry = (LabelNode) n; break; }
            }
            if (entry == null) {
                // Leader 0 (and malformed inputs) may not carry a LabelNode.
                // Keep a stable placeholder; callers that need a real target label
                // materialize it explicitly before transforming.
                entry = new LabelNode();
            }
            CfgBasicBlock b = new CfgBasicBlock(blocks.size(), s, e - 1, entry);
            for (int i = s; i < e; i++) b.instructions.add(insns.get(i));
            blocks.add(b);
            byStart.put(s, b);
        }
        if (blocks.isEmpty()) return new CfgGraph(mn, blocks, insns.size());

        // Normal edges.
        for (int bi = 0; bi < blocks.size(); bi++) {
            CfgBasicBlock b = blocks.get(bi);
            AbstractInsnNode last = lastExecutable(b);
            if (last instanceof JumpInsnNode) {
                LabelNode target = ((JumpInsnNode) last).label;
                Integer ti = labelIndex.get(target);
                if (ti != null && byStart.containsKey(ti)) link(b, byStart.get(ti));
                if (last.getOpcode() != org.objectweb.asm.Opcodes.GOTO && bi + 1 < blocks.size())
                    link(b, blocks.get(bi + 1));
            } else if (last instanceof TableSwitchInsnNode) {
                TableSwitchInsnNode sw = (TableSwitchInsnNode) last;
                addEdgeByLabel(b, sw.dflt, labelIndex, byStart);
                for (org.objectweb.asm.tree.LabelNode l : sw.labels) addEdgeByLabel(b, l, labelIndex, byStart);
            } else if (last instanceof LookupSwitchInsnNode) {
                LookupSwitchInsnNode sw = (LookupSwitchInsnNode) last;
                addEdgeByLabel(b, sw.dflt, labelIndex, byStart);
                for (org.objectweb.asm.tree.LabelNode l : sw.labels) addEdgeByLabel(b, l, labelIndex, byStart);
            } else if (b.hasFallThrough() && bi + 1 < blocks.size()) {
                link(b, blocks.get(bi + 1));
            }
        }
        // Exception edges: handler blocks are reached from every block whose
        // start lies in [try.start, try.end). This is deliberately conservative
        // (no precise may-throw analysis) and is what the transform consumes.
        for (org.objectweb.asm.tree.TryCatchBlockNode t : mn.tryCatchBlocks) {
            Integer hs = labelIndex.get(t.handler);
            CfgBasicBlock handler = hs == null ? null : byStart.get(hs);
            if (handler == null) continue;
            for (CfgBasicBlock b : blocks) {
                Integer ts = labelIndex.get(t.start), te = labelIndex.get(t.end);
                if (ts != null && te != null && b.startIndex >= ts && b.startIndex < te) addExceptionEdge(b, handler);
            }
        }
        return new CfgGraph(mn, blocks, insns.size());
    }

    private static boolean containsIdentity(List<AbstractInsnNode> insns, AbstractInsnNode target) {
        for (AbstractInsnNode n : insns) if (n == target) return true;
        return false;
    }

    private static AbstractInsnNode lastExecutable(CfgBasicBlock b) {
        for (int i = b.instructions.size() - 1; i >= 0; i--) {
            AbstractInsnNode n = b.instructions.get(i);
            if (n.getOpcode() >= 0) return n;
        }
        return b.instructions.isEmpty() ? null : b.instructions.get(b.instructions.size() - 1);
    }

    private static boolean coveredBy(MethodNode mn, org.objectweb.asm.tree.LabelNode l,
                                     org.objectweb.asm.tree.TryCatchBlockNode t) {
        int pos = 0, target = -1, start = -1, end = -1;
        for (AbstractInsnNode n = mn.instructions.getFirst(); n != null; n = n.getNext(), pos++) {
            if (n == l) target = pos;
            if (n == t.start) start = pos;
            if (n == t.end) end = pos;
        }
        return target >= 0 && start >= 0 && end >= 0 && target >= start && target < end;
    }

    private static void addLeader(Set<Integer> leaders, Integer i) { if (i != null) leaders.add(i); }
    private static void link(CfgBasicBlock a, CfgBasicBlock b) {
        if (!a.successors.contains(b)) a.successors.add(b);
        if (!b.predecessors.contains(a)) b.predecessors.add(a);
    }
    private static void addExceptionEdge(CfgBasicBlock a, CfgBasicBlock b) {
        if (!a.exceptionSuccessors.contains(b)) a.exceptionSuccessors.add(b);
        if (!b.exceptionPredecessors.contains(a)) b.exceptionPredecessors.add(a);
    }
    private static void addEdgeByLabel(CfgBasicBlock b, org.objectweb.asm.tree.LabelNode l,
                                       Map<LabelNode, Integer> labelIndex,
                                       Map<Integer, CfgBasicBlock> byStart) {
        Integer i = labelIndex.get(l);
        if (i != null && byStart.containsKey(i)) link(b, byStart.get(i));
    }

    public List<CfgBasicBlock> reachable() {
        if (blocks.isEmpty()) return Collections.emptyList();
        Set<CfgBasicBlock> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<CfgBasicBlock, Boolean>());
        Deque<CfgBasicBlock> q = new ArrayDeque<>();
        q.add(blocks.get(0)); seen.add(blocks.get(0));
        while (!q.isEmpty()) {
            CfgBasicBlock b = q.removeFirst();
            List<CfgBasicBlock> all = new ArrayList<>(b.successors);
            all.addAll(b.exceptionSuccessors);
            for (CfgBasicBlock s : all) if (seen.add(s)) q.addLast(s);
        }
        List<CfgBasicBlock> out = new ArrayList<>();
        for (CfgBasicBlock b : blocks) if (seen.contains(b)) out.add(b);
        return out;
    }
}



