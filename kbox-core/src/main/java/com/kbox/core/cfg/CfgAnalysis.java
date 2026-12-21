package com.kbox.core.cfg;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Deterministic whole-method CFG analysis used by the NextGen1219 control-flow
 * passes. Block ids are indices into {@link CfgGraph#blocks}. Dominance,
 * dominance frontiers and natural loops include the conservative exceptional
 * edges attached by {@link CfgGraph}. Natural loops are discovered from normal
 * back edges (a normal edge to a dominating header) and their bodies are
 * closed over both normal and exceptional predecessors. Postdominance is only
 * computed for blocks that can reach a terminal block; non-terminating
 * components have no postdominators instead of being assigned a fake exit.
 */
public final class CfgAnalysis {
    public enum EdgeKind { NONE, NORMAL, EXCEPTIONAL, BOTH }

    private final CfgGraph graph;
    private final int blockCount;
    private final boolean[] reachable;
    private final List<CfgBasicBlock> reachableBlocks;
    private final CfgBasicBlock[] immediateDominator;
    private final BitSet[] dominators;
    private final List<List<CfgBasicBlock>> dominatorChildren;
    private final BitSet[] postdominators;
    private final List<List<CfgBasicBlock>> dominanceFrontier;
    private final List<NaturalLoop> loops;
    private final int[] loopDepth;
    private final int[] loopNesting;
    private final boolean[][] backEdge;

    /** A natural loop with one header and all blocks that can reach its back edges. */
    public static final class NaturalLoop {
        public final CfgBasicBlock header;
        public final List<CfgBasicBlock> blocks;
        public final List<CfgBasicBlock> backEdgeSources;

        NaturalLoop(CfgBasicBlock header, List<CfgBasicBlock> blocks,
                    List<CfgBasicBlock> backEdgeSources) {
            this.header = header;
            this.blocks = Collections.unmodifiableList(blocks);
            this.backEdgeSources = Collections.unmodifiableList(backEdgeSources);
        }

        public boolean contains(int blockId) {
            for (CfgBasicBlock b : blocks) if (b.id == blockId) return true;
            return false;
        }
    }

    private CfgAnalysis(CfgGraph graph) {
        this.graph = graph;
        this.blockCount = graph.blocks.size();
        this.reachable = new boolean[blockCount];
        for (CfgBasicBlock b : graph.reachable()) reachable[b.id] = true;
        this.reachableBlocks = Collections.unmodifiableList(
                new ArrayList<CfgBasicBlock>(graph.reachable()));
        this.dominators = new BitSet[blockCount];
        this.immediateDominator = new CfgBasicBlock[blockCount];
        this.dominatorChildren = new ArrayList<List<CfgBasicBlock>>(blockCount);
        this.postdominators = new BitSet[blockCount];
        this.dominanceFrontier = new ArrayList<List<CfgBasicBlock>>(blockCount);
        this.loopDepth = new int[blockCount];
        this.loopNesting = new int[blockCount];
        this.backEdge = new boolean[blockCount][blockCount];
        for (int i = 0; i < blockCount; i++) {
            dominatorChildren.add(new ArrayList<CfgBasicBlock>());
            dominanceFrontier.add(new ArrayList<CfgBasicBlock>());
        }
        computeDominators();
        computePostdominators();
        computeDominanceFrontiers();
        this.loops = Collections.unmodifiableList(computeLoops());
    }

    public static CfgAnalysis analyze(CfgGraph graph) {
        if (graph == null) throw new IllegalArgumentException("graph");
        return new CfgAnalysis(graph);
    }

    public CfgGraph graph() { return graph; }

    public boolean isReachable(int blockId) {
        return blockId >= 0 && blockId < blockCount && reachable[blockId];
    }

    public List<CfgBasicBlock> reachableBlocks() { return reachableBlocks; }

    public List<CfgBasicBlock> unreachableBlocks() {
        List<CfgBasicBlock> out = new ArrayList<CfgBasicBlock>();
        for (CfgBasicBlock b : graph.blocks) if (!reachable[b.id]) out.add(b);
        return out;
    }

    public CfgBasicBlock immediateDominator(int blockId) {
        return valid(blockId) ? immediateDominator[blockId] : null;
    }

    public boolean dominates(int a, int b) {
        if (!valid(a) || !valid(b) || !reachable[a] || !reachable[b]) return false;
        return dominators[b].get(a);
    }

    public boolean strictlyDominates(int a, int b) {
        return a != b && dominates(a, b);
    }

    public List<CfgBasicBlock> dominatorTreeChildren(int blockId) {
        return valid(blockId) ? Collections.unmodifiableList(dominatorChildren.get(blockId))
                : Collections.<CfgBasicBlock>emptyList();
    }

    public boolean postdominates(int a, int b) {
        if (!valid(a) || !valid(b) || !reachable[a] || !reachable[b]) return false;
        return postdominators[b].get(a);
    }

    public List<CfgBasicBlock> dominanceFrontier(int blockId) {
        return valid(blockId) ? Collections.unmodifiableList(dominanceFrontier.get(blockId))
                : Collections.<CfgBasicBlock>emptyList();
    }

    public List<NaturalLoop> loops() { return loops; }

    public int loopDepth(int blockId) {
        return valid(blockId) ? loopDepth[blockId] : 0;
    }

    /** Maximum nesting level of this block; equals loopDepth for reducible graphs. */
    public int loopNesting(int blockId) {
        return valid(blockId) ? loopNesting[blockId] : 0;
    }

    public boolean isBackEdge(int fromId, int toId) {
        return valid(fromId) && valid(toId) && backEdge[fromId][toId];
    }

    public EdgeKind edgeKind(CfgBasicBlock from, CfgBasicBlock to) {
        if (from == null || to == null) return EdgeKind.NONE;
        boolean normal = from.successors.contains(to);
        boolean exceptional = from.exceptionSuccessors.contains(to);
        if (normal && exceptional) return EdgeKind.BOTH;
        if (normal) return EdgeKind.NORMAL;
        if (exceptional) return EdgeKind.EXCEPTIONAL;
        return EdgeKind.NONE;
    }

    private boolean valid(int id) { return id >= 0 && id < blockCount; }

    private void computeDominators() {
        if (blockCount == 0 || !reachable[0]) return;
        for (int i = 0; i < blockCount; i++) {
            dominators[i] = new BitSet(blockCount);
            if (reachable[i]) dominators[i].set(0, blockCount);
        }
        dominators[0].clear();
        dominators[0].set(0);
        boolean changed = true;
        while (changed) {
            changed = false;
            for (CfgBasicBlock b : reachableBlocks) {
                if (b.id == 0) continue;
                BitSet next = null;
                for (CfgBasicBlock p : allPredecessors(b)) {
                    if (!reachable[p.id]) continue;
                    if (next == null) next = (BitSet) dominators[p.id].clone();
                    else next.and(dominators[p.id]);
                }
                if (next == null) next = new BitSet(blockCount);
                next.set(b.id);
                if (!next.equals(dominators[b.id])) {
                    dominators[b.id] = next;
                    changed = true;
                }
            }
        }
        for (CfgBasicBlock b : reachableBlocks) {
            if (b.id == 0) continue;
            int best = -1;
            int bestSize = -1;
            for (int d = dominators[b.id].nextSetBit(0); d >= 0;
                 d = dominators[b.id].nextSetBit(d + 1)) {
                if (d == b.id) continue;
                int size = dominators[d].cardinality();
                if (size > bestSize) { best = d; bestSize = size; }
            }
            if (best >= 0) {
                immediateDominator[b.id] = graph.blocks.get(best);
                dominatorChildren.get(best).add(b);
            }
        }
    }

    private void computePostdominators() {
        if (blockCount == 0 || !reachable[0]) return;
        boolean[] canReachTerminal = new boolean[blockCount];
        Deque<CfgBasicBlock> work = new ArrayDeque<CfgBasicBlock>();
        for (CfgBasicBlock b : reachableBlocks) {
            if (allSuccessors(b).isEmpty()) {
                canReachTerminal[b.id] = true;
                work.addLast(b);
            }
        }
        while (!work.isEmpty()) {
            CfgBasicBlock b = work.removeFirst();
            for (CfgBasicBlock p : allPredecessors(b)) {
                if (reachable[p.id] && !canReachTerminal[p.id]) {
                    canReachTerminal[p.id] = true;
                    work.addLast(p);
                }
            }
        }
        for (int i = 0; i < blockCount; i++) {
            postdominators[i] = new BitSet(blockCount);
            if (canReachTerminal[i] && allSuccessors(graph.blocks.get(i)).isEmpty()) {
                postdominators[i].set(i);
            } else if (canReachTerminal[i]) {
                postdominators[i].set(0, blockCount);
            }
        }
        boolean changed = true;
        while (changed) {
            changed = false;
            for (int ri = reachableBlocks.size() - 1; ri >= 0; ri--) {
                CfgBasicBlock b = reachableBlocks.get(ri);
                if (!canReachTerminal[b.id]) continue;
                List<CfgBasicBlock> succ = allSuccessors(b);
                BitSet next = new BitSet(blockCount);
                next.set(b.id);
                BitSet intersection = null;
                for (CfgBasicBlock s : succ) {
                    if (!reachable[s.id] || !canReachTerminal[s.id]) continue;
                    if (intersection == null) intersection = (BitSet) postdominators[s.id].clone();
                    else intersection.and(postdominators[s.id]);
                }
                if (intersection != null) next.or(intersection);
                if (!next.equals(postdominators[b.id])) {
                    postdominators[b.id] = next;
                    changed = true;
                }
            }
        }
    }

    private void computeDominanceFrontiers() {
        if (blockCount == 0 || !reachable[0]) return;
        for (CfgBasicBlock b : reachableBlocks) {
            List<CfgBasicBlock> preds = allPredecessors(b);
            if (preds.size() < 2) continue;
            for (CfgBasicBlock p : preds) {
                if (!reachable[p.id]) continue;
                int runner = p.id;
                CfgBasicBlock idom = immediateDominator[b.id];
                int stop = idom == null ? 0 : idom.id;
                int guard = 0;
                while (runner != stop && runner >= 0 && guard++ <= blockCount) {
                    if (!dominanceFrontier.get(runner).contains(b)) dominanceFrontier.get(runner).add(b);
                    CfgBasicBlock up = immediateDominator[runner];
                    if (up == null || up.id == runner) break;
                    runner = up.id;
                }
            }
        }
    }

    private List<NaturalLoop> computeLoops() {
        Map<Integer, Set<Integer>> loopBlocks = new HashMap<Integer, Set<Integer>>();
        Map<Integer, Set<Integer>> loopBackSources = new HashMap<Integer, Set<Integer>>();
        for (CfgBasicBlock t : reachableBlocks) {
            for (CfgBasicBlock h : t.successors) {
                if (!reachable[h.id] || !dominates(h.id, t.id)) continue;
                backEdge[t.id][h.id] = true;
                Set<Integer> set = loopBlocks.get(h.id);
                if (set == null) { set = new LinkedHashSet<Integer>(); loopBlocks.put(h.id, set); }
                Set<Integer> sources = loopBackSources.get(h.id);
                if (sources == null) { sources = new LinkedHashSet<Integer>(); loopBackSources.put(h.id, sources); }
                sources.add(t.id);
                Deque<Integer> work = new ArrayDeque<Integer>();
                if (set.add(t.id)) work.add(t.id);
                if (set.add(h.id)) work.add(h.id);
                while (!work.isEmpty()) {
                    int x = work.removeFirst();
                    for (CfgBasicBlock p : allPredecessors(graph.blocks.get(x))) {
                        if (!reachable[p.id] || set.contains(p.id)) continue;
                        set.add(p.id);
                        work.addLast(p.id);
                    }
                }
            }
        }
        List<Integer> headers = new ArrayList<Integer>(loopBlocks.keySet());
        Collections.sort(headers);
        Comparator<CfgBasicBlock> byId = new Comparator<CfgBasicBlock>() {
            public int compare(CfgBasicBlock a, CfgBasicBlock b) { return Integer.compare(a.id, b.id); }
        };
        List<NaturalLoop> out = new ArrayList<NaturalLoop>();
        for (Integer h : headers) {
            List<CfgBasicBlock> bs = new ArrayList<CfgBasicBlock>();
            for (Integer id : loopBlocks.get(h)) bs.add(graph.blocks.get(id));
            Collections.sort(bs, byId);
            List<CfgBasicBlock> src = new ArrayList<CfgBasicBlock>();
            for (Integer id : loopBackSources.get(h)) src.add(graph.blocks.get(id));
            Collections.sort(src, byId);
            out.add(new NaturalLoop(graph.blocks.get(h), bs, src));
        }
        for (NaturalLoop loop : out) {
            for (CfgBasicBlock b : loop.blocks) {
                loopDepth[b.id]++;
                loopNesting[b.id] = Math.max(loopNesting[b.id], loopDepth[b.id]);
            }
        }
        return out;
    }

    private List<CfgBasicBlock> allPredecessors(CfgBasicBlock b) {
        List<CfgBasicBlock> out = new ArrayList<CfgBasicBlock>(b.predecessors);
        for (CfgBasicBlock p : b.exceptionPredecessors) if (!out.contains(p)) out.add(p);
        return out;
    }

    private List<CfgBasicBlock> allSuccessors(CfgBasicBlock b) {
        List<CfgBasicBlock> out = new ArrayList<CfgBasicBlock>(b.successors);
        for (CfgBasicBlock s : b.exceptionSuccessors) if (!out.contains(s)) out.add(s);
        return out;
    }
}