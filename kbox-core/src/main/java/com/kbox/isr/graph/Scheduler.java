package com.kbox.isr.graph;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;

/**
 * Deterministic FIFO dispatch of basic blocks.
 *
 * <p>The scheduler only decides which block runs next; it never decides how a
 * block transfers control. The evaluator enqueues the successor block it
 * computed from the executed instruction, so the resulting order is fully
 * determined by the bytecode.</p>
 */
public final class Scheduler {

    private final Deque<Integer> worklist = new ArrayDeque<Integer>();
    private final List<Integer> history = new ArrayList<Integer>();
    private final int maxDispatch;
    private boolean exhausted;

    public Scheduler(int entryBlockId) {
        this(entryBlockId, 0);
    }

    /**
     * @param entryBlockId first block to run
     * @param maxDispatch  maximum number of dispatches, or {@code 0} for none
     */
    public Scheduler(int entryBlockId, int maxDispatch) {
        this.maxDispatch = maxDispatch;
        schedule(entryBlockId);
    }

    /** Enqueues one block; false when the dispatch limit is already reached. */
    public boolean schedule(int blockId) {
        if (blockId < 0) {
            return false;
        }
        if (maxDispatch > 0 && history.size() >= maxDispatch) {
            exhausted = true;
            return false;
        }
        worklist.addLast(Integer.valueOf(blockId));
        return true;
    }

    public boolean hasNext() {
        return !worklist.isEmpty();
    }

    public int next() {
        if (worklist.isEmpty()) {
            throw new IllegalStateException("scheduler worklist is empty");
        }
        int blockId = worklist.removeFirst().intValue();
        history.add(Integer.valueOf(blockId));
        return blockId;
    }

    public int getPendingCount() {
        return worklist.size();
    }

    public int getScheduledCount() {
        return history.size();
    }

    public List<Integer> getHistory() {
        return Collections.unmodifiableList(history);
    }

    public boolean isExhausted() {
        return exhausted;
    }
}
