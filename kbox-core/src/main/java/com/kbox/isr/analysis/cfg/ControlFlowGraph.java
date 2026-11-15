package com.kbox.isr.analysis.cfg;

import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;

import org.objectweb.asm.Opcodes;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Explicit, reusable control-flow graph of one method.
 *
 * <p>The graph is built only from data the P1 frontend already guarantees:
 * exact bytecode offsets, the unified instruction model (including branch,
 * switch and throw categories) and the parsed exception table. It never reads
 * ASM nodes.</p>
 *
 * <p>Block leaders are: the first instruction, every branch/switch target,
 * every instruction following a branch/switch/return/throw (so dead code still
 * gets its own block, same as the JVM verifier's reachability rules) and every
 * exception handler plus protected-range boundaries. Because the ranges come
 * from the class file, an exception edge records the exact protected range and
 * whether it fully covers the source block.</p>
 *
 * <p>When the underlying data cannot support a faithful graph the builder does
 * not throw and does not silently pretend: the graph carries a
 * {@link Status} and human-readable {@link #getProblems()}.</p>
 */
public final class ControlFlowGraph {

    /** Outcome of {@link #build(IsrMethod)}. */
    public enum Status {
        /** All instructions covered by blocks, every edge resolved. */
        OK,
        /** Abstract or native method: no code, therefore no graph. */
        NO_CODE,
        /** Legacy JSR/RET method: edges are an explicit approximation. */
        LEGACY_SUBROUTINE,
        /** Bytecode offsets are not exact, so no block boundary is trustworthy. */
        INEXACT_BCI,
        /** Internal coverage check failed; the graph must not be used. */
        INCONSISTENT
    }

    private final String methodName;
    private final String methodDescriptor;
    private final List<BasicBlock> blocks;
    private final List<CfgEdge> edges;
    private final TreeMap<Integer, BasicBlock> blocksByStartBci;
    private final Status status;
    private final List<String> problems;
    private final int instructionCount;
    private final int backEdgeCount;
    private final Set<Integer> loopHeaderBlockIds;

    private ControlFlowGraph(IsrMethod method, List<BasicBlock> blocks,
                             List<CfgEdge> edges, Status status,
                             List<String> problems, int instructionCount) {
        this.methodName = method.getName();
        this.methodDescriptor = method.getDescriptor();
        this.blocks = Collections.unmodifiableList(blocks);
        this.edges = Collections.unmodifiableList(edges);
        this.blocksByStartBci = new TreeMap<Integer, BasicBlock>();
        for (BasicBlock b : blocks) {
            blocksByStartBci.put(Integer.valueOf(b.getStartBci()), b);
        }
        this.status = status;
        this.problems = Collections.unmodifiableList(problems);
        this.instructionCount = instructionCount;

        int backEdges = 0;
        Set<Integer> headers = new TreeSet<Integer>();
        for (CfgEdge e : edges) {
            if (e.isExceptionEdge()) {
                continue;
            }
            if (e.getTargetBlockId() <= e.getSourceBlockId()) {
                backEdges++;
                headers.add(Integer.valueOf(e.getTargetBlockId()));
            }
        }
        this.backEdgeCount = backEdges;
        this.loopHeaderBlockIds = Collections.unmodifiableSet(headers);
    }

    // ------------------------------------------------------------------
    // Construction
    // ------------------------------------------------------------------

    /** Builds the graph of one method; never throws for malformed input. */
    public static ControlFlowGraph build(IsrMethod method) {
        List<String> problems = new ArrayList<String>();
        List<IsrInstruction> instructions = method.getInstructions();

        if (!method.hasCode() || instructions.isEmpty()) {
            return new ControlFlowGraph(method, new ArrayList<BasicBlock>(),
                    new ArrayList<CfgEdge>(), Status.NO_CODE, problems, 0);
        }
        if (!method.isBciExact()) {
            problems.add("bytecode offsets are not exact; control flow not built");
            return new ControlFlowGraph(method, new ArrayList<BasicBlock>(),
                    new ArrayList<CfgEdge>(), Status.INEXACT_BCI, problems,
                    instructions.size());
        }

        Map<Integer, Integer> indexByBci = new HashMap<Integer, Integer>();
        for (int i = 0; i < instructions.size(); i++) {
            int bci = instructions.get(i).getBci();
            if (bci < 0) {
                problems.add("instruction #" + i + " has no bytecode offset");
                return new ControlFlowGraph(method, new ArrayList<BasicBlock>(),
                        new ArrayList<CfgEdge>(), Status.INEXACT_BCI, problems,
                        instructions.size());
            }
            indexByBci.put(Integer.valueOf(bci), Integer.valueOf(i));
        }

        boolean legacy = method.hasLegacySubroutine();
        if (legacy) {
            problems.add("legacy JSR/RET subroutine: edges are an approximation");
        }

        Set<Integer> leaders = new TreeSet<Integer>();
        leaders.add(Integer.valueOf(instructions.get(0).getBci()));
        for (int i = 0; i < instructions.size(); i++) {
            IsrInstruction ins = instructions.get(i);
            IsrInstruction.Kind kind = ins.getKind();
            if (kind == IsrInstruction.Kind.GOTO
                    || kind == IsrInstruction.Kind.CONDITIONAL) {
                addLeader(leaders, indexByBci, ins.getJumpTarget(), "branch", problems);
                addFallthroughLeader(leaders, instructions, i);
            } else if (kind == IsrInstruction.Kind.SWITCH) {
                addLeader(leaders, indexByBci, ins.getJumpTarget(), "switch default", problems);
                int[] targets = ins.getSwitchTargets();
                if (targets != null) {
                    for (int t = 0; t < targets.length; t++) {
                        addLeader(leaders, indexByBci, targets[t], "switch case", problems);
                    }
                }
                addFallthroughLeader(leaders, instructions, i);
            } else if (kind == IsrInstruction.Kind.RETURN
                    || kind == IsrInstruction.Kind.THROW) {
                addFallthroughLeader(leaders, instructions, i);
            } else if (ins.getOpcode() == Opcodes.RET) {
                // RET is not a fall-through in the JVM; only the legacy marker
                // records the approximation.
                addFallthroughLeader(leaders, instructions, i);
            }
        }

        int codeLength = method.getCodeLength();
        for (int i = 0; i < method.getExceptionTable().size(); i++) {
            IsrMethod.TryCatch tc = method.getExceptionTable().get(i);
            addLeader(leaders, indexByBci, tc.getHandlerBci(), "exception handler", problems);
            if (tc.getStartBci() >= 0 && indexByBci.containsKey(Integer.valueOf(tc.getStartBci()))) {
                leaders.add(Integer.valueOf(tc.getStartBci()));
            } else if (tc.getStartBci() >= 0) {
                problems.add("try start " + tc.getStartBci() + " is not an instruction boundary");
            }
            if (tc.getEndBci() >= 0 && tc.getEndBci() < codeLength
                    && indexByBci.containsKey(Integer.valueOf(tc.getEndBci()))) {
                leaders.add(Integer.valueOf(tc.getEndBci()));
            }
        }

        List<Integer> sortedLeaders = new ArrayList<Integer>(leaders);
        List<BasicBlock> blocks = new ArrayList<BasicBlock>();
        for (int bi = 0; bi < sortedLeaders.size(); bi++) {
            int startBci = sortedLeaders.get(bi).intValue();
            int startIndex = indexByBci.get(Integer.valueOf(startBci)).intValue();
            int endIndex = bi + 1 < sortedLeaders.size()
                    ? indexByBci.get(sortedLeaders.get(bi + 1)).intValue()
                    : instructions.size();
            int endBci = endIndex < instructions.size()
                    ? instructions.get(endIndex).getBci()
                    : (codeLength > 0 ? codeLength
                    : instructions.get(instructions.size() - 1).getBci() + 1);
            if (endBci <= startBci) {
                problems.add("empty block at " + startBci);
                continue;
            }
            blocks.add(new BasicBlock(bi, startBci, endBci,
                    instructions.subList(startIndex, endIndex)));
        }

        Map<Integer, BasicBlock> byStart = new HashMap<Integer, BasicBlock>();
        for (BasicBlock b : blocks) {
            byStart.put(Integer.valueOf(b.getStartBci()), b);
        }

        List<CfgEdge> edges = new ArrayList<CfgEdge>();
        Set<String> seenEdges = new HashSet<String>();
        for (int bi = 0; bi < blocks.size(); bi++) {
            BasicBlock block = blocks.get(bi);
            IsrInstruction term = block.getTerminator();
            if (term == null) {
                continue;
            }
            IsrInstruction.Kind kind = term.getKind();
            int nextBci = block.getEndBci();
            BasicBlock next = byStart.get(Integer.valueOf(nextBci));

            if (kind == IsrInstruction.Kind.SEQUENTIAL) {
                if (term.getOpcode() == Opcodes.RET) {
                    continue; // legacy: target is only known at run time
                }
                if (next == null) {
                    problems.add("block B" + block.getId()
                            + " falls off the end of the code at " + nextBci);
                } else {
                    addEdge(edges, seenEdges, block, next, CfgEdge.Kind.FALLTHROUGH,
                            -1, null, -1, -1, false);
                }
            } else if (kind == IsrInstruction.Kind.CONDITIONAL) {
                BasicBlock taken = byStart.get(Integer.valueOf(term.getJumpTarget()));
                if (taken == null) {
                    problems.add("branch target " + term.getJumpTarget() + " of B"
                            + block.getId() + " is not a block");
                } else {
                    addEdge(edges, seenEdges, block, taken,
                            CfgEdge.Kind.CONDITIONAL_TAKEN, -1, null, -1, -1, false);
                }
                if (next == null) {
                    problems.add("conditional at B" + block.getId()
                            + " has no fall-through block");
                } else {
                    addEdge(edges, seenEdges, block, next,
                            CfgEdge.Kind.CONDITIONAL_NOT_TAKEN, -1, null, -1, -1, false);
                }
            } else if (kind == IsrInstruction.Kind.GOTO) {
                BasicBlock target = byStart.get(Integer.valueOf(term.getJumpTarget()));
                if (target == null) {
                    problems.add("goto target " + term.getJumpTarget() + " of B"
                            + block.getId() + " is not a block");
                } else {
                    addEdge(edges, seenEdges, block, target, CfgEdge.Kind.GOTO,
                            -1, null, -1, -1, false);
                }
            } else if (kind == IsrInstruction.Kind.SWITCH) {
                BasicBlock dflt = byStart.get(Integer.valueOf(term.getJumpTarget()));
                if (dflt == null) {
                    problems.add("switch default " + term.getJumpTarget() + " of B"
                            + block.getId() + " is not a block");
                } else {
                    addEdge(edges, seenEdges, block, dflt,
                            CfgEdge.Kind.SWITCH_DEFAULT, -1, null, -1, -1, false);
                }
                int[] keys = term.getSwitchKeys();
                int[] targets = term.getSwitchTargets();
                if (keys != null && targets != null) {
                    for (int s = 0; s < targets.length; s++) {
                        BasicBlock target = byStart.get(Integer.valueOf(targets[s]));
                        if (target == null) {
                            problems.add("switch case target " + targets[s] + " of B"
                                    + block.getId() + " is not a block");
                        } else {
                            addEdge(edges, seenEdges, block, target,
                                    CfgEdge.Kind.SWITCH_CASE, keys[s], null,
                                    -1, -1, false);
                        }
                    }
                }
            }
            // RETURN / THROW have no normal successor.
        }

        for (int ti = 0; ti < method.getExceptionTable().size(); ti++) {
            IsrMethod.TryCatch tc = method.getExceptionTable().get(ti);
            BasicBlock handler = byStart.get(Integer.valueOf(tc.getHandlerBci()));
            if (handler == null) {
                problems.add("exception handler " + tc.getHandlerBci()
                        + " is not a block");
                continue;
            }
            for (BasicBlock block : blocks) {
                if (block.getStartBci() >= tc.getEndBci()
                        || block.getEndBci() <= tc.getStartBci()) {
                    continue;
                }
                boolean whole = block.getStartBci() >= tc.getStartBci()
                        && block.getEndBci() <= tc.getEndBci();
                addEdge(edges, seenEdges, block, handler, CfgEdge.Kind.EXCEPTION,
                        -1, tc.getType(), tc.getStartBci(), tc.getEndBci(), whole);
            }
        }

        int covered = 0;
        for (BasicBlock b : blocks) {
            covered += b.getInstructionCount();
        }
        if (covered != instructions.size()) {
            problems.add("block coverage " + covered + " != instruction count "
                    + instructions.size());
        }
        if (!blocks.isEmpty() && blocks.get(0).getStartBci() != 0) {
            problems.add("code does not start at BCI 0");
        }

        Status status = legacy ? Status.LEGACY_SUBROUTINE : Status.OK;
        for (int p = 0; p < problems.size(); p++) {
            String problem = problems.get(p);
            if (problem.startsWith("block coverage")
                    || problem.startsWith("code does not start")
                    || problem.startsWith("empty block")) {
                status = Status.INCONSISTENT;
                break;
            }
        }

        ControlFlowGraph graph = new ControlFlowGraph(method, blocks, edges,
                status, problems, instructions.size());
        graph.markReachable();
        return graph;
    }

    private static void addLeader(Set<Integer> leaders, Map<Integer, Integer> indexByBci,
                                  int bci, String what, List<String> problems) {
        if (bci < 0) {
            problems.add(what + " target is unresolved (-1)");
            return;
        }
        if (!indexByBci.containsKey(Integer.valueOf(bci))) {
            problems.add(what + " target " + bci + " is not an instruction boundary");
            return;
        }
        leaders.add(Integer.valueOf(bci));
    }

    private static void addFallthroughLeader(Set<Integer> leaders,
                                             List<IsrInstruction> instructions,
                                             int index) {
        if (index + 1 < instructions.size()) {
            leaders.add(Integer.valueOf(instructions.get(index + 1).getBci()));
        }
    }

    private static void addEdge(List<CfgEdge> edges, Set<String> seen,
                                BasicBlock source, BasicBlock target, CfgEdge.Kind kind,
                                int switchKey, String exceptionType,
                                int tryStart, int tryEnd, boolean wholeBlock) {
        CfgEdge edge = new CfgEdge(source.getId(), target.getId(), kind, switchKey,
                exceptionType, tryStart, tryEnd, wholeBlock);
        if (seen.add(edge.dedupeKey())) {
            edges.add(edge);
            source.addOutgoing(edge);
            target.addIncoming(edge);
        }
    }

    private void markReachable() {
        if (blocks.isEmpty()) {
            return;
        }
        Deque<BasicBlock> work = new ArrayDeque<BasicBlock>();
        BasicBlock entry = blocks.get(0);
        entry.setReachable(true);
        work.add(entry);
        while (!work.isEmpty()) {
            BasicBlock block = work.poll();
            for (int i = 0; i < block.getOutgoingEdges().size(); i++) {
                int targetId = block.getOutgoingEdges().get(i).getTargetBlockId();
                BasicBlock target = blocks.get(targetId);
                if (!target.isReachable()) {
                    target.setReachable(true);
                    work.add(target);
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    public String getMethodName() {
        return methodName;
    }

    public String getMethodDescriptor() {
        return methodDescriptor;
    }

    public Status getStatus() {
        return status;
    }

    public List<String> getProblems() {
        return problems;
    }

    /** True when block/edge data may be consumed by later analyses. */
    public boolean isUsable() {
        return status == Status.OK || status == Status.LEGACY_SUBROUTINE;
    }

    public List<BasicBlock> getBlocks() {
        return blocks;
    }

    public int getBlockCount() {
        return blocks.size();
    }

    public List<CfgEdge> getEdges() {
        return edges;
    }

    public int getEdgeCount() {
        return edges.size();
    }

    public int getInstructionCount() {
        return instructionCount;
    }

    public BasicBlock getEntryBlock() {
        return blocks.isEmpty() ? null : blocks.get(0);
    }

    /** Block whose start offset equals {@code startBci}, or {@code null}. */
    public BasicBlock getBlockByStartBci(int startBci) {
        return blocksByStartBci.get(Integer.valueOf(startBci));
    }

    /** Block containing the instruction at {@code bci}, or {@code null}. */
    public BasicBlock getBlockAtBci(int bci) {
        Map.Entry<Integer, BasicBlock> entry =
                blocksByStartBci.floorEntry(Integer.valueOf(bci));
        if (entry == null) {
            return null;
        }
        BasicBlock block = entry.getValue();
        return block.containsBci(bci) ? block : null;
    }

    public int getReachableBlockCount() {
        int n = 0;
        for (BasicBlock b : blocks) {
            if (b.isReachable()) {
                n++;
            }
        }
        return n;
    }

    public int getBackEdgeCount() {
        return backEdgeCount;
    }

    /** Block ids that are targets of a back edge (natural loop headers). */
    public Set<Integer> getLoopHeaderBlockIds() {
        return loopHeaderBlockIds;
    }

    /** True when any dominance-style loop is present. */
    public boolean hasLoop() {
        return backEdgeCount > 0;
    }

    public String describe() {
        StringBuilder sb = new StringBuilder();
        sb.append(methodName).append(methodDescriptor).append(' ').append(status)
                .append(": ").append(blocks.size()).append(" blocks, ")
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
