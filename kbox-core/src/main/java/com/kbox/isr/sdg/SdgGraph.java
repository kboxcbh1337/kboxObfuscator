package com.kbox.isr.sdg;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Semantic dependency graph of one method.
 *
 * <p>The graph is an immutable value object: nodes are numbered densely from
 * zero in a deterministic construction order, edges are kept in construction
 * order, and no hashing affects any externally visible ordering. A graph with a
 * status other than {@link Status#OK} must not be consumed by later layers.</p>
 */
public final class SdgGraph {

    /** Whether the graph carries usable dependency information. */
    public enum Status {
        /** Dependencies were built from an exact, usable control-flow graph. */
        OK,
        /** Abstract or native method: no code, therefore no graph. */
        NO_CODE,
        /** The P2 control-flow graph is not usable (inexact BCI / inconsistent). */
        UNUSABLE_CFG
    }

    /**
     * Quantitative coverage of the build. The validator turns these numbers
     * into pass/fail checks, so "complete" is an assertion, not a claim.
     */
    public static final class Coverage {
        int instructionCount;
        int instructionNodes;
        int effectSites;
        int effectSitesMapped;
        int localReadSites;
        int localReadSitesWithDefinition;
        int protectedThrowingSites;
        int protectedThrowingSitesWithEdge;
        int allocationCount;
        int allocationsMapped;
        int identityOperationCount;
        int identityOperationsMapped;

        public int getInstructionCount() {
            return instructionCount;
        }

        public int getInstructionNodes() {
            return instructionNodes;
        }

        public int getEffectSites() {
            return effectSites;
        }

        public int getEffectSitesMapped() {
            return effectSitesMapped;
        }

        public int getLocalReadSites() {
            return localReadSites;
        }

        public int getLocalReadSitesWithDefinition() {
            return localReadSitesWithDefinition;
        }

        public int getProtectedThrowingSites() {
            return protectedThrowingSites;
        }

        public int getProtectedThrowingSitesWithEdge() {
            return protectedThrowingSitesWithEdge;
        }

        public int getAllocationCount() {
            return allocationCount;
        }

        public int getAllocationsMapped() {
            return allocationsMapped;
        }

        public int getIdentityOperationCount() {
            return identityOperationCount;
        }

        public int getIdentityOperationsMapped() {
            return identityOperationsMapped;
        }
    }

    private final String methodKey;
    private final Status status;
    private final List<String> problems;
    private final List<SdgNode> nodes;
    private final List<SdgEdge> edges;
    private final Coverage coverage;
    private final Map<Integer, SdgNode> nodesById;
    private final Map<Integer, SdgNode> instructionNodesByBci;
    private final Map<Integer, List<SdgEdge>> outgoing;
    private final Map<Integer, List<SdgEdge>> incoming;

    SdgGraph(String methodKey, Status status, List<String> problems,
             List<SdgNode> nodes, List<SdgEdge> edges, Coverage coverage) {
        this.methodKey = methodKey;
        this.status = status;
        this.problems = Collections.unmodifiableList(
                new ArrayList<String>(problems));
        this.nodes = Collections.unmodifiableList(new ArrayList<SdgNode>(nodes));
        this.edges = Collections.unmodifiableList(new ArrayList<SdgEdge>(edges));
        this.coverage = coverage;
        this.nodesById = new LinkedHashMap<Integer, SdgNode>();
        this.instructionNodesByBci = new HashMap<Integer, SdgNode>();
        for (int i = 0; i < this.nodes.size(); i++) {
            SdgNode node = this.nodes.get(i);
            nodesById.put(Integer.valueOf(node.getId()), node);
            if (node.isInstruction() && node.getBci() >= 0) {
                instructionNodesByBci.put(Integer.valueOf(node.getBci()), node);
            }
        }
        this.outgoing = new HashMap<Integer, List<SdgEdge>>();
        this.incoming = new HashMap<Integer, List<SdgEdge>>();
        for (int i = 0; i < this.edges.size(); i++) {
            SdgEdge edge = this.edges.get(i);
            outgoingOf(edge.getSourceId()).add(edge);
            incomingOf(edge.getTargetId()).add(edge);
        }
    }

    private List<SdgEdge> outgoingOf(int nodeId) {
        Integer key = Integer.valueOf(nodeId);
        List<SdgEdge> list = outgoing.get(key);
        if (list == null) {
            list = new ArrayList<SdgEdge>();
            outgoing.put(key, list);
        }
        return list;
    }

    private List<SdgEdge> incomingOf(int nodeId) {
        Integer key = Integer.valueOf(nodeId);
        List<SdgEdge> list = incoming.get(key);
        if (list == null) {
            list = new ArrayList<SdgEdge>();
            incoming.put(key, list);
        }
        return list;
    }

    public String getMethodKey() {
        return methodKey;
    }

    public Status getStatus() {
        return status;
    }

    public boolean isUsable() {
        return status == Status.OK;
    }

    public List<String> getProblems() {
        return problems;
    }

    public List<SdgNode> getNodes() {
        return nodes;
    }

    public int getNodeCount() {
        return nodes.size();
    }

    public List<SdgEdge> getEdges() {
        return edges;
    }

    public int getEdgeCount() {
        return edges.size();
    }

    public Coverage getCoverage() {
        return coverage;
    }

    /** Node with the given id, or {@code null}. */
    public SdgNode getNode(int id) {
        return nodesById.get(Integer.valueOf(id));
    }

    /** Instruction node located at {@code bci}, or {@code null}. */
    public SdgNode findInstructionNode(int bci) {
        return instructionNodesByBci.get(Integer.valueOf(bci));
    }

    public List<SdgNode> getNodesOfKind(SdgNode.Kind kind) {
        List<SdgNode> result = new ArrayList<SdgNode>();
        for (int i = 0; i < nodes.size(); i++) {
            if (nodes.get(i).getKind() == kind) {
                result.add(nodes.get(i));
            }
        }
        return result;
    }

    public List<SdgEdge> getEdgesOfKind(SdgEdge.Kind kind) {
        List<SdgEdge> result = new ArrayList<SdgEdge>();
        for (int i = 0; i < edges.size(); i++) {
            if (edges.get(i).getKind() == kind) {
                result.add(edges.get(i));
            }
        }
        return result;
    }

    public int getEdgeCount(SdgEdge.Kind kind) {
        return getEdgesOfKind(kind).size();
    }

    public List<SdgEdge> getOutgoingEdges(int nodeId) {
        List<SdgEdge> list = outgoing.get(Integer.valueOf(nodeId));
        return list == null
                ? Collections.<SdgEdge>emptyList()
                : Collections.unmodifiableList(list);
    }

    public List<SdgEdge> getIncomingEdges(int nodeId) {
        List<SdgEdge> list = incoming.get(Integer.valueOf(nodeId));
        return list == null
                ? Collections.<SdgEdge>emptyList()
                : Collections.unmodifiableList(list);
    }

    /** First edge with the exact source, target and kind, or {@code null}. */
    public SdgEdge findEdge(int sourceId, int targetId, SdgEdge.Kind kind) {
        List<SdgEdge> list = outgoing.get(Integer.valueOf(sourceId));
        if (list == null) {
            return null;
        }
        for (int i = 0; i < list.size(); i++) {
            SdgEdge edge = list.get(i);
            if (edge.getTargetId() == targetId && edge.getKind() == kind) {
                return edge;
            }
        }
        return null;
    }

    public boolean hasEdge(int sourceId, int targetId, SdgEdge.Kind kind) {
        return findEdge(sourceId, targetId, kind) != null;
    }

    public String describe() {
        StringBuilder sb = new StringBuilder();
        sb.append(methodKey).append(' ').append(status).append(": ")
                .append(nodes.size()).append(" nodes, ")
                .append(edges.size()).append(" edges");
        for (int i = 0; i < problems.size(); i++) {
            sb.append("\n  ! ").append(problems.get(i));
        }
        return sb.toString();
    }

    @Override
    public String toString() {
        return describe();
    }
}
