package com.kbox.isr.analysis.cfg;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;

/**
 * Immediate-dominator tree of one {@link ControlFlowGraph}.
 *
 * <p>Computed with the iterative Cooper-Harvey-Kennedy formulation over the
 * reverse post-order of the graph. All edge kinds are included, so exception
 * handlers are dominated by the blocks that can reach them; this is the
 * conservative choice for later semantic-dependency construction.</p>
 *
 * <p>Unreachable blocks have no dominator (-1) and never dominate anything.</p>
 */
public final class Dominators {

    private final ControlFlowGraph graph;
    private final int[] idom;
    private final int[] rpoIndex;

    private Dominators(ControlFlowGraph graph, int[] idom, int[] rpoIndex) {
        this.graph = graph;
        this.idom = idom;
        this.rpoIndex = rpoIndex;
    }

    public static Dominators compute(ControlFlowGraph graph) {
        int n = graph.getBlockCount();
        int[] idom = new int[n];
        int[] rpoIndex = new int[n];
        Arrays.fill(idom, -1);
        Arrays.fill(rpoIndex, -1);
        if (n == 0) {
            return new Dominators(graph, idom, rpoIndex);
        }

        List<Integer> rpo = reversePostOrder(graph);
        for (int i = 0; i < rpo.size(); i++) {
            rpoIndex[rpo.get(i).intValue()] = i;
        }
        int entry = graph.getEntryBlock().getId();
        idom[entry] = entry;
        if (rpo.size() > 1) {
            boolean changed = true;
            while (changed) {
                changed = false;
                for (int i = 0; i < rpo.size(); i++) {
                    int blockId = rpo.get(i).intValue();
                    if (blockId == entry) {
                        continue;
                    }
                    int newIdom = -1;
                    List<CfgEdge> incoming = graph.getBlocks().get(blockId)
                            .getIncomingEdges();
                    for (int p = 0; p < incoming.size(); p++) {
                        int pred = incoming.get(p).getSourceBlockId();
                        if (idom[pred] == -1) {
                            continue; // predecessor not processed yet
                        }
                        newIdom = newIdom == -1 ? pred
                                : intersect(pred, newIdom, idom, rpoIndex);
                    }
                    if (newIdom != -1 && idom[blockId] != newIdom) {
                        idom[blockId] = newIdom;
                        changed = true;
                    }
                }
            }
        }
        return new Dominators(graph, idom, rpoIndex);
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

    private static List<Integer> reversePostOrder(ControlFlowGraph graph) {
        int n = graph.getBlockCount();
        boolean[] visited = new boolean[n];
        List<Integer> postOrder = new ArrayList<Integer>(n);
        Deque<int[]> stack = new ArrayDeque<int[]>();
        // Each frame is {blockId, nextEdgeIndex}.
        stack.push(new int[]{graph.getEntryBlock().getId(), 0});
        visited[graph.getEntryBlock().getId()] = true;
        while (!stack.isEmpty()) {
            int[] frame = stack.peek();
            List<CfgEdge> outgoing = graph.getBlocks().get(frame[0]).getOutgoingEdges();
            if (frame[1] < outgoing.size()) {
                int target = outgoing.get(frame[1]).getTargetBlockId();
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

    /** Immediate dominator of a block, or -1 when unreachable. */
    public int getImmediateDominator(int blockId) {
        return blockId >= 0 && blockId < idom.length ? idom[blockId] : -1;
    }

    /** Reverse-post-order index of a block, or -1 when unreachable. */
    public int getReversePostOrderIndex(int blockId) {
        return blockId >= 0 && blockId < rpoIndex.length ? rpoIndex[blockId] : -1;
    }

    public int getReachableBlockCount() {
        int n = 0;
        for (int i = 0; i < idom.length; i++) {
            if (idom[i] != -1) {
                n++;
            }
        }
        return n;
    }

    /** True when {@code dominator} dominates {@code block} (reflexive). */
    public boolean dominates(int dominator, int block) {
        if (dominator < 0 || block < 0 || dominator >= idom.length
                || block >= idom.length) {
            return false;
        }
        if (idom[block] == -1 || idom[dominator] == -1) {
            return false;
        }
        int current = block;
        for (int guard = 0; guard <= idom.length; guard++) {
            if (current == dominator) {
                return true;
            }
            int next = idom[current];
            if (next == current || next == -1) {
                return false;
            }
            current = next;
        }
        return false;
    }
}
