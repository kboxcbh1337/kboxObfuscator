package com.kbox.isr.analysis.cfg;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Immediate post-dominator tree of one {@link ControlFlowGraph}.
 *
 * <p>The tree is computed by running the Cooper-Harvey-Kennedy formulation on
 * the reverse of the normal control-flow graph, rooted at a virtual exit node
 * that receives every block without a normal successor ({@code return},
 * {@code athrow} and fall-off-the-end blocks).</p>
 *
 * <p>Only normal (non-exception) edges participate. Exceptional control
 * transfer is represented separately by the semantic dependency graph's
 * exception edges, so mixing it into post-dominance would make every throwing
 * block post-dominated by a handler and would erase the real branch structure.
 * This restriction is explicit: blocks whose only way out is an exception edge
 * are treated as exits.</p>
 */
public final class PostDominators {

    private final ControlFlowGraph graph;
    private final int[] ipdom;
    private final boolean[] reachesExit;
    private final int virtualExitId;

    private PostDominators(ControlFlowGraph graph, int[] ipdom,
                           boolean[] reachesExit) {
        this.graph = graph;
        this.ipdom = ipdom;
        this.reachesExit = reachesExit;
        this.virtualExitId = graph.getBlockCount();
    }

    public static PostDominators compute(ControlFlowGraph graph) {
        int n = graph.getBlockCount();
        int[] ipdom = new int[n];
        boolean[] reachesExit = new boolean[n];
        Arrays.fill(ipdom, -1);
        if (n == 0) {
            return new PostDominators(graph, ipdom, reachesExit);
        }

        int virtual = n;
        List<Set<Integer>> successors = new ArrayList<Set<Integer>>(n);
        for (int v = 0; v < n; v++) {
            successors.add(new LinkedHashSet<Integer>());
        }
        for (int e = 0; e < graph.getEdges().size(); e++) {
            CfgEdge edge = graph.getEdges().get(e);
            if (edge.isExceptionEdge()) {
                continue;
            }
            successors.get(edge.getSourceBlockId())
                    .add(Integer.valueOf(edge.getTargetBlockId()));
        }

        // Reverse graph: every original edge v -> w becomes w -> v, and the
        // virtual exit points at every block that has no normal successor.
        List<Set<Integer>> reverseSuccessors = new ArrayList<Set<Integer>>(n + 1);
        for (int v = 0; v <= n; v++) {
            reverseSuccessors.add(new LinkedHashSet<Integer>());
        }
        boolean[] isExit = new boolean[n];
        for (int v = 0; v < n; v++) {
            if (!graph.getBlocks().get(v).isReachable()) {
                continue;
            }
            if (successors.get(v).isEmpty()) {
                isExit[v] = true;
                reverseSuccessors.get(virtual).add(Integer.valueOf(v));
            }
            for (Integer w : successors.get(v)) {
                reverseSuccessors.get(w.intValue()).add(Integer.valueOf(v));
            }
        }

        List<Integer> rpo = reversePostOrder(reverseSuccessors, virtual);
        int[] rpoIndex = new int[n + 1];
        Arrays.fill(rpoIndex, -1);
        for (int i = 0; i < rpo.size(); i++) {
            rpoIndex[rpo.get(i).intValue()] = i;
        }

        int[] idom = new int[n + 1];
        Arrays.fill(idom, -1);
        idom[virtual] = virtual;

        boolean changed = true;
        while (changed) {
            changed = false;
            for (int i = 0; i < rpo.size(); i++) {
                int block = rpo.get(i).intValue();
                if (block == virtual) {
                    continue;
                }
                // Predecessors in the reverse graph are the normal successors
                // of the block, plus the virtual exit for exit blocks.
                List<Integer> predecessors =
                        new ArrayList<Integer>(successors.get(block));
                if (isExit[block]) {
                    predecessors.add(Integer.valueOf(virtual));
                }
                int newIdom = -1;
                for (int p = 0; p < predecessors.size(); p++) {
                    int pred = predecessors.get(p).intValue();
                    if (idom[pred] == -1) {
                        continue;
                    }
                    newIdom = newIdom == -1 ? pred
                            : intersect(pred, newIdom, idom, rpoIndex);
                }
                if (newIdom != -1 && idom[block] != newIdom) {
                    idom[block] = newIdom;
                    changed = true;
                }
            }
        }

        for (int v = 0; v < n; v++) {
            if (idom[v] == -1) {
                ipdom[v] = -1;
                reachesExit[v] = false;
            } else if (idom[v] == virtual) {
                ipdom[v] = -1;
                reachesExit[v] = true;
            } else {
                ipdom[v] = idom[v];
                reachesExit[v] = true;
            }
        }
        return new PostDominators(graph, ipdom, reachesExit);
    }

    private static int intersect(int a, int b, int[] idom, int[] rpoIndex) {
        int finger1 = a;
        int finger2 = b;
        while (finger1 != finger2) {
            int guard = 0;
            while (rpoIndex[finger1] > rpoIndex[finger2]) {
                finger1 = idom[finger1];
                if (finger1 == -1 || ++guard > rpoIndex.length) {
                    return -1;
                }
            }
            while (rpoIndex[finger2] > rpoIndex[finger1]) {
                finger2 = idom[finger2];
                if (finger2 == -1 || ++guard > rpoIndex.length) {
                    return -1;
                }
            }
        }
        return finger1;
    }

    private static List<Integer> reversePostOrder(List<Set<Integer>> successors,
                                                  int root) {
        int size = successors.size();
        int[][] succ = new int[size][];
        for (int i = 0; i < size; i++) {
            Set<Integer> set = successors.get(i);
            int[] array = new int[set.size()];
            int index = 0;
            for (Integer target : set) {
                array[index++] = target.intValue();
            }
            succ[i] = array;
        }

        boolean[] visited = new boolean[size];
        List<Integer> postOrder = new ArrayList<Integer>(size);
        Deque<int[]> stack = new ArrayDeque<int[]>();
        visited[root] = true;
        stack.push(new int[]{root, 0});
        while (!stack.isEmpty()) {
            int[] frame = stack.peek();
            if (frame[1] < succ[frame[0]].length) {
                int target = succ[frame[0]][frame[1]];
                frame[1]++;
                if (!visited[target]) {
                    visited[target] = true;
                    stack.push(new int[]{target, 0});
                }
            } else {
                postOrder.add(Integer.valueOf(frame[0]));
                stack.pop();
            }
        }
        List<Integer> rpo = new ArrayList<Integer>(postOrder.size());
        for (int i = postOrder.size() - 1; i >= 0; i--) {
            rpo.add(postOrder.get(i));
        }
        return rpo;
    }

    public ControlFlowGraph getGraph() {
        return graph;
    }

    /** Immediate post-dominator, or -1 when the block is an exit. */
    public int getImmediatePostDominator(int blockId) {
        return blockId >= 0 && blockId < ipdom.length ? ipdom[blockId] : -1;
    }

    /**
     * True when {@code postDominator} post-dominates {@code block}
     * (reflexive). Returns false when either block cannot reach an exit.
     */
    public boolean postDominates(int postDominator, int block) {
        if (postDominator < 0 || block < 0 || postDominator >= ipdom.length
                || block >= ipdom.length) {
            return false;
        }
        if (postDominator == block) {
            return true;
        }
        if (!reachesExit[postDominator] || !reachesExit[block]) {
            return false;
        }
        int current = block;
        for (int guard = 0; guard <= ipdom.length; guard++) {
            if (current == postDominator) {
                return true;
            }
            int next = ipdom[current];
            if (next == -1 || next == current) {
                return false;
            }
            current = next;
        }
        return false;
    }

    /** True when the block participates in a path that reaches an exit. */
    public boolean reachesExit(int blockId) {
        return blockId >= 0 && blockId < reachesExit.length && reachesExit[blockId];
    }

    /** Block id used for the virtual exit (equal to the block count). */
    public int getVirtualExitId() {
        return virtualExitId;
    }

    public int getReachingExitCount() {
        int count = 0;
        for (int i = 0; i < reachesExit.length; i++) {
            if (reachesExit[i]) {
                count++;
            }
        }
        return count;
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("PostDominators(");
        sb.append(graph.getMethodName()).append(graph.getMethodDescriptor());
        sb.append(", ").append(getReachingExitCount()).append(" blocks reach exit)");
        return sb.toString();
    }
}
