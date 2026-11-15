package com.kbox.isr.sdg;

/**
 * Deterministic textual projection of an {@link SdgGraph}.
 *
 * <p>The output is a pure function of the graph: nodes follow their dense ids,
 * edges follow construction order, and no hash code, timestamp or memory
 * address is included. Two builds of the same method therefore produce the
 * same text, which makes the graph usable as a reproducible artifact and as
 * regression evidence.</p>
 */
public final class SdgSerializer {

    private SdgSerializer() {
    }

    public static String toText(SdgGraph graph) {
        StringBuilder sb = new StringBuilder();
        sb.append("SDG ").append(graph.getMethodKey())
                .append(' ').append(graph.getStatus())
                .append(" nodes=").append(graph.getNodeCount())
                .append(" edges=").append(graph.getEdgeCount())
                .append('\n');
        for (int i = 0; i < graph.getNodes().size(); i++) {
            SdgNode node = graph.getNodes().get(i);
            sb.append("N ").append(node.getId())
                    .append(' ').append(node.getKind())
                    .append(" bci=").append(node.getBci())
                    .append(" block=").append(node.getBlockId())
                    .append(" var=").append(node.getVarIndex())
                    .append(" label=").append(node.getLabel())
                    .append('\n');
        }
        for (int i = 0; i < graph.getEdges().size(); i++) {
            SdgEdge edge = graph.getEdges().get(i);
            sb.append("E ").append(edge.getSourceId())
                    .append(" -> ").append(edge.getTargetId())
                    .append(' ').append(edge.getKind())
                    .append(' ').append(edge.getEvidence())
                    .append('\n');
        }
        return sb.toString();
    }

    /** One-line count summary, stable per method. */
    public static String toSummary(SdgGraph graph) {
        StringBuilder sb = new StringBuilder();
        sb.append(graph.getMethodKey()).append(' ').append(graph.getStatus())
                .append(" nodes=").append(graph.getNodeCount())
                .append(" edges=").append(graph.getEdgeCount());
        for (int k = 0; k < SdgEdge.Kind.values().length; k++) {
            SdgEdge.Kind kind = SdgEdge.Kind.values()[k];
            int count = graph.getEdgeCount(kind);
            if (count > 0) {
                sb.append(' ').append(kind).append('=').append(count);
            }
        }
        return sb.toString();
    }
}
