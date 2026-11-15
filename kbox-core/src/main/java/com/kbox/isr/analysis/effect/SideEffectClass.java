package com.kbox.isr.analysis.effect;

/** Coarse observable state an effect may touch. */
public enum SideEffectClass {
    /** No observable state (not emitted in P2). */
    NONE,
    /** Heap object state of a known receiver. */
    HEAP_STATE,
    /** Static / class-level state of the whole program. */
    GLOBAL_STATE,
    /** Monitor ownership and happens-before ordering. */
    SYNCHRONIZATION,
    /** Exceptional control transfer. */
    EXCEPTION,
    /** External I/O (heuristic owner-based classification). */
    IO,
    /** Reflection / method-handle use (heuristic). */
    REFLECTION,
    /** Class loading / class initialization (heuristic). */
    CLASS_LOADING
}
