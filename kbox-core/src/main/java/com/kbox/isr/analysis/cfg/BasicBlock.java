package com.kbox.isr.analysis.cfg;

import com.kbox.isr.frontend.IsrInstruction;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * One maximal straight-line run of instructions of a {@link ControlFlowGraph}.
 *
 * <p>Blocks are created only from real instruction boundaries, so
 * {@link #getStartBci()} and {@link #getEndBci()} are exact bytecode offsets
 * (the end is exclusive). The block never reorders or copies instructions; it
 * holds references into the parsed {@link IsrInstruction} list.</p>
 */
public final class BasicBlock {

    private final int id;
    private final int startBci;
    private final int endBci;
    private final List<IsrInstruction> instructions;
    private final List<CfgEdge> outgoing = new ArrayList<CfgEdge>();
    private final List<CfgEdge> incoming = new ArrayList<CfgEdge>();
    private boolean reachable;

    BasicBlock(int id, int startBci, int endBci,
               List<IsrInstruction> instructions) {
        this.id = id;
        this.startBci = startBci;
        this.endBci = endBci;
        this.instructions = Collections.unmodifiableList(
                new ArrayList<IsrInstruction>(instructions));
    }

    public int getId() {
        return id;
    }

    public int getStartBci() {
        return startBci;
    }

    /** Exclusive end offset (start of the next block or end of the code). */
    public int getEndBci() {
        return endBci;
    }

    public List<IsrInstruction> getInstructions() {
        return instructions;
    }

    public int getInstructionCount() {
        return instructions.size();
    }

    public IsrInstruction getFirstInstruction() {
        return instructions.isEmpty() ? null : instructions.get(0);
    }

    public IsrInstruction getLastInstruction() {
        return instructions.isEmpty() ? null : instructions.get(instructions.size() - 1);
    }

    /** Last instruction, which determines the outgoing normal edges. */
    public IsrInstruction getTerminator() {
        return getLastInstruction();
    }

    public List<CfgEdge> getOutgoingEdges() {
        return Collections.unmodifiableList(outgoing);
    }

    public List<CfgEdge> getIncomingEdges() {
        return Collections.unmodifiableList(incoming);
    }

    public boolean isReachable() {
        return reachable;
    }

    /** True when {@code bci} is an instruction of this block. */
    public boolean containsBci(int bci) {
        return bci >= startBci && bci < endBci;
    }

    void addOutgoing(CfgEdge edge) {
        outgoing.add(edge);
    }

    void addIncoming(CfgEdge edge) {
        incoming.add(edge);
    }

    void setReachable(boolean reachable) {
        this.reachable = reachable;
    }

    @Override
    public String toString() {
        return "B" + id + "[" + startBci + "," + endBci + ") x"
                + instructions.size() + (reachable ? "" : " unreachable");
    }
}
