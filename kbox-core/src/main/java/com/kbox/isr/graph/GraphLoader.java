package com.kbox.isr.graph;

import com.kbox.isr.analysis.cfg.BasicBlock;
import com.kbox.isr.analysis.cfg.CfgEdge;
import com.kbox.isr.analysis.cfg.ControlFlowGraph;
import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;
import com.kbox.isr.sdg.SdgGraph;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Loads one method into an executable block graph.
 *
 * <p>P5 is CFG-driven: the graph built here is the only control-flow source
 * used by {@link GraphEvaluator}. The optional {@link SdgGraph} is never
 * evaluated; it is validated for availability and recorded as evidence so the
 * P9 planner can later compare data dependencies with actual execution.</p>
 *
 * <p>Every check is fail-closed: when the block/edge data cannot be trusted the
 * loader returns {@link Status#UNUSABLE} with explicit problems instead of
 * throwing or guessing.</p>
 */
public final class GraphLoader {

    /** Outcome of {@link #load(IsrMethod)}. */
    public enum Status {
        /** Block/edge data is complete and internally consistent. */
        OK,
        /** Abstract or native method: there is no code to execute. */
        NO_CODE,
        /** Coverage, boundary or edge validation failed. */
        UNUSABLE
    }

    /** Read-only view of one CFG edge. */
    public static final class Edge {
        private final int sourceBlockId;
        private final int targetBlockId;
        private final CfgEdge.Kind kind;
        private final int switchKey;
        private final String exceptionType;
        private final int tryStartBci;
        private final int tryEndBci;
        private final boolean wholeBlockProtected;

        private Edge(CfgEdge edge) {
            this.sourceBlockId = edge.getSourceBlockId();
            this.targetBlockId = edge.getTargetBlockId();
            this.kind = edge.getKind();
            this.switchKey = edge.getSwitchKey();
            this.exceptionType = edge.getExceptionType();
            this.tryStartBci = edge.getTryStartBci();
            this.tryEndBci = edge.getTryEndBci();
            this.wholeBlockProtected = edge.isWholeBlockProtected();
        }

        public int getSourceBlockId() {
            return sourceBlockId;
        }

        public int getTargetBlockId() {
            return targetBlockId;
        }

        public CfgEdge.Kind getKind() {
            return kind;
        }

        public int getSwitchKey() {
            return switchKey;
        }

        /** Handler type of an exception edge, or {@code null} for any. */
        public String getExceptionType() {
            return exceptionType;
        }

        public int getTryStartBci() {
            return tryStartBci;
        }

        public int getTryEndBci() {
            return tryEndBci;
        }

        public boolean isWholeBlockProtected() {
            return wholeBlockProtected;
        }

        public boolean isExceptionEdge() {
            return kind == CfgEdge.Kind.EXCEPTION;
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append('B').append(sourceBlockId).append(" -").append(kind)
                    .append("-> B").append(targetBlockId);
            if (kind == CfgEdge.Kind.SWITCH_CASE) {
                sb.append(" key=").append(switchKey);
            }
            if (kind == CfgEdge.Kind.EXCEPTION) {
                sb.append(" ").append(exceptionType == null ? "any" : exceptionType);
            }
            return sb.toString();
        }
    }

    /** Read-only view of one basic block. */
    public static final class Block {
        private final int id;
        private final int startBci;
        private final int endBci;
        private final boolean reachable;
        private final List<IsrInstruction> instructions;
        private final List<Edge> outgoingEdges;

        private Block(BasicBlock block) {
            this.id = block.getId();
            this.startBci = block.getStartBci();
            this.endBci = block.getEndBci();
            this.reachable = block.isReachable();
            this.instructions = block.getInstructions();
            List<Edge> edges = new ArrayList<Edge>();
            for (CfgEdge edge : block.getOutgoingEdges()) {
                edges.add(new Edge(edge));
            }
            this.outgoingEdges = Collections.unmodifiableList(edges);
        }

        public int getId() {
            return id;
        }

        public int getStartBci() {
            return startBci;
        }

        /** Exclusive end offset of the block. */
        public int getEndBci() {
            return endBci;
        }

        public boolean isReachable() {
            return reachable;
        }

        public List<IsrInstruction> getInstructions() {
            return instructions;
        }

        public int getInstructionCount() {
            return instructions.size();
        }

        public IsrInstruction getTerminator() {
            return instructions.isEmpty() ? null : instructions.get(instructions.size() - 1);
        }

        public List<Edge> getOutgoingEdges() {
            return outgoingEdges;
        }

        public boolean containsBci(int bci) {
            return bci >= startBci && bci < endBci;
        }

        @Override
        public String toString() {
            return "B" + id + "[" + startBci + "," + endBci + ") x"
                    + instructions.size();
        }
    }

    /** Loaded method graph plus its validation evidence. */
    public static final class Graph {
        private final IsrMethod method;
        private final ControlFlowGraph cfg;
        private final List<Block> blocks;
        private final List<Edge> edges;
        private final TreeMap<Integer, Block> blocksByStartBci;
        private final Map<Integer, Block> blocksById;
        private final Status status;
        private final List<String> problems;
        private final List<String> notes;
        private final int sdgNodeCount;
        private final String sdgStatus;
        private final int instructionCount;

        private Graph(IsrMethod method, ControlFlowGraph cfg, List<Block> blocks,
                      Status status, List<String> problems, List<String> notes,
                      int sdgNodeCount, String sdgStatus, int instructionCount) {
            this.method = method;
            this.cfg = cfg;
            this.blocks = Collections.unmodifiableList(blocks);
            List<Edge> allEdges = new ArrayList<Edge>();
            TreeMap<Integer, Block> byStart = new TreeMap<Integer, Block>();
            Map<Integer, Block> byId = new HashMap<Integer, Block>();
            for (Block block : blocks) {
                allEdges.addAll(block.getOutgoingEdges());
                byStart.put(Integer.valueOf(block.getStartBci()), block);
                byId.put(Integer.valueOf(block.getId()), block);
            }
            this.edges = Collections.unmodifiableList(allEdges);
            this.blocksByStartBci = byStart;
            this.blocksById = byId;
            this.status = status;
            this.problems = Collections.unmodifiableList(problems);
            this.notes = Collections.unmodifiableList(notes);
            this.sdgNodeCount = sdgNodeCount;
            this.sdgStatus = sdgStatus;
            this.instructionCount = instructionCount;
        }

        public IsrMethod getMethod() {
            return method;
        }

        /** Underlying P2 graph, or {@code null} when loading stopped early. */
        public ControlFlowGraph getCfg() {
            return cfg;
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

        /** Non-fatal observations such as missing SDG evidence. */
        public List<String> getNotes() {
            return notes;
        }

        public List<Block> getBlocks() {
            return blocks;
        }

        public int getBlockCount() {
            return blocks.size();
        }

        public List<Edge> getEdges() {
            return edges;
        }

        public int getEdgeCount() {
            return edges.size();
        }

        public int getInstructionCount() {
            return instructionCount;
        }

        public Block getBlock(int id) {
            return blocksById.get(Integer.valueOf(id));
        }

        /** Block that contains {@code bci}, or {@code null}. */
        public Block getBlockAtBci(int bci) {
            Map.Entry<Integer, Block> entry =
                    blocksByStartBci.floorEntry(Integer.valueOf(bci));
            if (entry == null) {
                return null;
            }
            Block block = entry.getValue();
            return block.containsBci(bci) ? block : null;
        }

        public Block getEntryBlock() {
            if (blocks.isEmpty()) {
                return null;
            }
            return blocksByStartBci.get(Integer.valueOf(0));
        }

        /** SDG node count recorded as evidence, or -1 when no SDG was given. */
        public int getSdgNodeCount() {
            return sdgNodeCount;
        }

        /** SDG status name recorded as evidence, or {@code null}. */
        public String getSdgStatus() {
            return sdgStatus;
        }

        @Override
        public String toString() {
            return method + " [" + status + "] blocks=" + blocks.size()
                    + " edges=" + edges.size();
        }
    }

    private GraphLoader() {
    }

    public static Graph load(IsrMethod method) {
        return load(method, null);
    }

    /**
     * Loads {@code method} and optionally records SDG evidence.
     *
     * @throws IllegalArgumentException when {@code method} is null
     */
    public static Graph load(IsrMethod method, SdgGraph sdg) {
        if (method == null) {
            throw new IllegalArgumentException("method must not be null");
        }
        List<String> problems = new ArrayList<String>();
        List<String> notes = new ArrayList<String>();
        int sdgNodes = -1;
        String sdgStatus = null;
        if (sdg != null) {
            sdgStatus = sdg.getStatus().name();
            sdgNodes = sdg.getNodeCount();
            if (sdg.getStatus() == SdgGraph.Status.OK) {
                notes.add("sdg evidence: nodes=" + sdgNodes + " edges="
                        + sdg.getEdgeCount());
            } else {
                notes.add("sdg status " + sdg.getStatus()
                        + ": graph evaluation stays CFG-driven");
            }
        }

        List<IsrInstruction> instructions = method.getInstructions();
        if (!method.hasCode() || instructions.isEmpty()) {
            notes.add("method has no code");
            return new Graph(method, null, new ArrayList<Block>(), Status.NO_CODE,
                    problems, notes, sdgNodes, sdgStatus, 0);
        }
        if (!method.isBciExact()) {
            problems.add("bytecode offsets are not exact");
            return new Graph(method, null, new ArrayList<Block>(), Status.UNUSABLE,
                    problems, notes, sdgNodes, sdgStatus, instructions.size());
        }

        ControlFlowGraph cfg = ControlFlowGraph.build(method);
        if (!cfg.isUsable()) {
            problems.add("control flow graph status " + cfg.getStatus());
            problems.addAll(cfg.getProblems());
            return new Graph(method, cfg, new ArrayList<Block>(),
                    Status.UNUSABLE, problems, notes, sdgNodes, sdgStatus,
                    instructions.size());
        }
        if (cfg.getStatus() == ControlFlowGraph.Status.LEGACY_SUBROUTINE) {
            notes.add("legacy JSR/RET subroutine: evaluation is unsupported");
        }

        List<Block> blocks = new ArrayList<Block>();
        Map<Integer, Block> byId = new HashMap<Integer, Block>();
        TreeMap<Integer, Block> byStart = new TreeMap<Integer, Block>();
        for (BasicBlock basic : cfg.getBlocks()) {
            Block block = new Block(basic);
            blocks.add(block);
            byId.put(Integer.valueOf(block.getId()), block);
            byStart.put(Integer.valueOf(block.getStartBci()), block);
        }
        if (blocks.isEmpty()) {
            problems.add("graph has no block");
        } else if (blocks.get(0).getStartBci() != 0) {
            problems.add("code does not start at BCI 0");
        }

        Map<Integer, Integer> indexByBci = new HashMap<Integer, Integer>();
        for (int i = 0; i < instructions.size(); i++) {
            indexByBci.put(Integer.valueOf(instructions.get(i).getBci()),
                    Integer.valueOf(i));
        }
        boolean[] covered = new boolean[instructions.size()];
        int coveredCount = 0;
        for (Block block : blocks) {
            if (block.getInstructionCount() == 0) {
                problems.add("block B" + block.getId() + " is empty");
            }
            for (IsrInstruction instruction : block.getInstructions()) {
                Integer index = indexByBci.get(Integer.valueOf(instruction.getBci()));
                if (index == null) {
                    problems.add("block B" + block.getId()
                            + " holds an instruction without a known offset");
                    continue;
                }
                int slot = index.intValue();
                if (covered[slot]) {
                    problems.add("instruction at " + instruction.getBci()
                            + " is covered twice");
                } else {
                    covered[slot] = true;
                    coveredCount++;
                }
            }
        }
        for (int i = 0; i < covered.length; i++) {
            if (!covered[i]) {
                problems.add("instruction at " + instructions.get(i).getBci()
                        + " is not covered by a block");
            }
        }
        if (coveredCount != instructions.size()) {
            problems.add("coverage " + coveredCount + " != instruction count "
                    + instructions.size());
        }

        for (Block block : blocks) {
            for (Edge edge : block.getOutgoingEdges()) {
                if (!byId.containsKey(Integer.valueOf(edge.getTargetBlockId()))) {
                    problems.add("edge " + edge + " targets an unknown block");
                }
            }
            IsrInstruction terminator = block.getTerminator();
            if (terminator == null) {
                continue;
            }
            if (terminator.getJumpTarget() >= 0
                    && blockAtBci(byStart, terminator.getJumpTarget()) == null) {
                problems.add("jump target " + terminator.getJumpTarget()
                        + " of B" + block.getId() + " is not a block start");
            }
            int[] switchTargets = terminator.getSwitchTargets();
            if (switchTargets != null) {
                for (int t = 0; t < switchTargets.length; t++) {
                    if (blockAtBci(byStart, switchTargets[t]) == null) {
                        problems.add("switch target " + switchTargets[t]
                                + " of B" + block.getId()
                                + " is not a block start");
                    }
                }
            }
        }

        for (IsrMethod.TryCatch tryCatch : method.getExceptionTable()) {
            if (blockAtBci(byStart, tryCatch.getHandlerBci()) == null) {
                problems.add("exception handler " + tryCatch.getHandlerBci()
                        + " is not a block start");
            }
        }

        Status status = problems.isEmpty() ? Status.OK : Status.UNUSABLE;
        return new Graph(method, cfg, blocks, status, problems, notes, sdgNodes,
                sdgStatus, instructions.size());
    }

    private static Block blockAtBci(TreeMap<Integer, Block> byStart, int bci) {
        Map.Entry<Integer, Block> entry = byStart.floorEntry(Integer.valueOf(bci));
        if (entry == null) {
            return null;
        }
        Block block = entry.getValue();
        return block.containsBci(bci) ? block : null;
    }
}
