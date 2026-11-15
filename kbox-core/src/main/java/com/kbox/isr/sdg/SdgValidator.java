package com.kbox.isr.sdg;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Structural and coverage validator of one {@link SdgGraph}.
 *
 * <p>The validator does not repair anything. It proves, or refutes, three
 * properties the rest of ISR-X relies on:</p>
 * <ol>
 *   <li>every edge connects existing nodes, is not a self-loop and carries
 *       non-empty evidence;</li>
 *   <li>the node numbering is dense and deterministic (id == position);</li>
 *   <li>the coverage counters recorded by the builder are complete: every
 *       instruction has a node, every effect site is mapped, every resolved
 *       local read has a definition, every protected throwing site has a
 *       handler edge, and every allocation / identity operation is mapped.</li>
 * </ol>
 */
public final class SdgValidator {

    /** Outcome of one validation run. */
    public static final class Result {
        private final List<String> checks;
        private final List<String> problems;

        private Result(List<String> checks, List<String> problems) {
            this.checks = checks;
            this.problems = problems;
        }

        public boolean isConsistent() {
            return problems.isEmpty();
        }

        public List<String> getChecks() {
            return checks;
        }

        public List<String> getProblems() {
            return problems;
        }

        public int getCheckCount() {
            return checks.size();
        }

        public int getProblemCount() {
            return problems.size();
        }

        public String format() {
            StringBuilder sb = new StringBuilder();
            sb.append("SDG validation: ").append(checks.size())
                    .append(" checks, ").append(problems.size())
                    .append(" problems");
            for (int i = 0; i < problems.size(); i++) {
                sb.append("\n  ! ").append(problems.get(i));
            }
            return sb.toString();
        }

        @Override
        public String toString() {
            return format();
        }
    }

    private SdgValidator() {
    }

    public static Result validate(SdgGraph graph) {
        List<String> checks = new ArrayList<String>();
        List<String> problems = new ArrayList<String>();

        if (graph.getStatus() != SdgGraph.Status.OK) {
            boolean empty = graph.getNodeCount() == 0 && graph.getEdgeCount() == 0;
            record(checks, problems, "non-OK graph is empty", empty,
                    "graph status " + graph.getStatus() + " still carries "
                            + graph.getNodeCount() + " nodes and "
                            + graph.getEdgeCount() + " edges");
            return new Result(checks, problems);
        }

        boolean denseIds = true;
        for (int i = 0; i < graph.getNodes().size(); i++) {
            if (graph.getNodes().get(i).getId() != i) {
                denseIds = false;
                break;
            }
        }
        record(checks, problems, "node ids are dense", denseIds,
                "node id does not match its position");

        boolean endpointsExist = true;
        boolean evidencePresent = true;
        boolean noSelfLoops = true;
        boolean instructionsLocated = true;
        boolean memoryConnected = true;
        Set<String> edgeKeys = new HashSet<String>();
        boolean noDuplicates = true;

        for (int e = 0; e < graph.getEdges().size(); e++) {
            SdgEdge edge = graph.getEdges().get(e);
            SdgNode source = graph.getNode(edge.getSourceId());
            SdgNode target = graph.getNode(edge.getTargetId());
            if (source == null || target == null) {
                endpointsExist = false;
                problems.add("edge " + edge + " references a missing node");
                continue;
            }
            if (edge.getEvidence() == null || edge.getEvidence().isEmpty()) {
                evidencePresent = false;
                problems.add("edge " + edge + " has no evidence");
            }
            if (edge.getSourceId() == edge.getTargetId()) {
                noSelfLoops = false;
                problems.add("edge " + edge + " is a self loop");
            }
            String key = edge.getSourceId() + "|" + edge.getTargetId() + "|"
                    + edge.getKind() + "|" + edge.getEvidence();
            if (!edgeKeys.add(key)) {
                noDuplicates = false;
                problems.add("edge " + edge + " is duplicated");
            }
            if ((edge.getKind() == SdgEdge.Kind.CONTROL
                    || edge.getKind() == SdgEdge.Kind.EXCEPTION)
                    && (!source.isInstruction() || !target.isInstruction())) {
                problems.add("edge " + edge + " must connect instructions");
            }
        }
        record(checks, problems, "edge endpoints exist", endpointsExist, null);
        record(checks, problems, "edge evidence is present", evidencePresent, null);
        record(checks, problems, "no self loops", noSelfLoops, null);
        record(checks, problems, "no duplicate edges", noDuplicates, null);

        for (int n = 0; n < graph.getNodes().size(); n++) {
            SdgNode node = graph.getNodes().get(n);
            if (node.isInstruction() && node.getBlockId() < 0) {
                instructionsLocated = false;
                problems.add("instruction node " + node.getId()
                        + " has no block id");
            }
            if (node.isMemory()
                    && graph.getOutgoingEdges(node.getId()).isEmpty()
                    && graph.getIncomingEdges(node.getId()).isEmpty()) {
                memoryConnected = false;
                problems.add("memory node " + node.getId()
                        + " has no incident edge");
            }
        }
        record(checks, problems, "instructions carry block ids",
                instructionsLocated, null);
        record(checks, problems, "memory nodes are connected",
                memoryConnected, null);

        SdgGraph.Coverage coverage = graph.getCoverage();
        record(checks, problems, "all instructions have nodes",
                coverage.getInstructionNodes() == coverage.getInstructionCount(),
                "instruction nodes " + coverage.getInstructionNodes()
                        + " != instructions " + coverage.getInstructionCount());
        record(checks, problems, "all effect sites are mapped",
                coverage.getEffectSitesMapped() == coverage.getEffectSites(),
                "mapped effect sites " + coverage.getEffectSitesMapped()
                        + " != effect sites " + coverage.getEffectSites());
        record(checks, problems, "all resolved local reads have definitions",
                coverage.getLocalReadSitesWithDefinition()
                        == coverage.getLocalReadSites(),
                "read sites with definition "
                        + coverage.getLocalReadSitesWithDefinition()
                        + " != read sites " + coverage.getLocalReadSites());
        record(checks, problems, "all protected throwing sites have handler edges",
                coverage.getProtectedThrowingSitesWithEdge()
                        == coverage.getProtectedThrowingSites(),
                "throwing sites with exception edge "
                        + coverage.getProtectedThrowingSitesWithEdge()
                        + " != protected throwing sites "
                        + coverage.getProtectedThrowingSites());
        record(checks, problems, "all allocations are mapped",
                coverage.getAllocationsMapped() == coverage.getAllocationCount(),
                "mapped allocations " + coverage.getAllocationsMapped()
                        + " != allocations " + coverage.getAllocationCount());
        record(checks, problems, "all identity operations are mapped",
                coverage.getIdentityOperationsMapped()
                        == coverage.getIdentityOperationCount(),
                "mapped identity operations "
                        + coverage.getIdentityOperationsMapped()
                        + " != identity operations "
                        + coverage.getIdentityOperationCount());

        return new Result(checks, problems);
    }

    private static void record(List<String> checks, List<String> problems,
                               String name, boolean ok, String detail) {
        checks.add((ok ? "[PASS] " : "[FAIL] ") + name);
        if (!ok && detail != null) {
            problems.add(name + ": " + detail);
        }
    }
}
