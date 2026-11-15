package com.kbox.isr.analysis.effect;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * One observable effect site found in a method.
 *
 * <p>The site carries its exact bytecode offset, its position in program
 * order, the operands that identify the target, its side-effect class, its
 * implicit exception information and the ids of earlier sites it is ordered
 * against (same field target or monitor operations). It does not invent
 * dependency edges that would require points-to information: those belong to
 * the semantic dependency graph (P3).</p>
 */
public final class EffectSite {

    /** How the target was classified when no class path is available. */
    public enum HeuristicDomain {
        /** No heuristic applied. */
        NONE,
        /** {@code java/lang/reflect/**}. */
        REFLECTION,
        /** {@code java/lang/invoke/**}. */
        METHOD_HANDLE,
        /** {@code java/io/**}, {@code java/nio/**}, {@code java/net/**}. */
        IO,
        /** {@code java/io/ObjectInputStream} / {@code ObjectOutputStream}. */
        SERIALIZATION,
        /** {@code java/lang/ClassLoader} or {@code Class.forName}. */
        CLASS_LOADING
    }

    private final int id;
    private final EffectKind kind;
    private final int bci;
    private final int sourceLine;
    private final String owner;
    private final String name;
    private final String descriptor;
    private final HeuristicDomain domain;
    private final boolean canThrow;
    private final List<String> implicitExceptions;
    private final List<Integer> orderingDependencies;

    EffectSite(int id, EffectKind kind, int bci, int sourceLine, String owner,
               String name, String descriptor, HeuristicDomain domain,
               boolean canThrow, List<String> implicitExceptions,
               List<Integer> orderingDependencies) {
        this.id = id;
        this.kind = kind;
        this.bci = bci;
        this.sourceLine = sourceLine;
        this.owner = owner;
        this.name = name;
        this.descriptor = descriptor;
        this.domain = domain;
        this.canThrow = canThrow;
        this.implicitExceptions = Collections.unmodifiableList(
                new ArrayList<String>(implicitExceptions));
        this.orderingDependencies = Collections.unmodifiableList(
                new ArrayList<Integer>(orderingDependencies));
    }

    /** Stable id, equal to {@link #getOrder()} inside one method. */
    public int getId() {
        return id;
    }

    /** Position in program order (0-based, dense). */
    public int getOrder() {
        return id;
    }

    public EffectKind getKind() {
        return kind;
    }

    public int getBci() {
        return bci;
    }

    /** Source line, or -1 when no LineNumberTable covers the instruction. */
    public int getSourceLine() {
        return sourceLine;
    }

    /** Owner class (internal name) of a field/call site, otherwise null. */
    public String getOwner() {
        return owner;
    }

    public String getName() {
        return name;
    }

    public String getDescriptor() {
        return descriptor;
    }

    public HeuristicDomain getDomain() {
        return domain;
    }

    /** True when the classification relied on an owner-name heuristic. */
    public boolean isHeuristic() {
        return domain != HeuristicDomain.NONE;
    }

    /** True when the instruction can throw implicitly or explicitly. */
    public boolean canThrow() {
        return canThrow;
    }

    public List<String> getImplicitExceptions() {
        return implicitExceptions;
    }

    /** Ids of earlier sites that must stay before this one. */
    public List<Integer> getOrderingDependencies() {
        return orderingDependencies;
    }

    /**
     * Side-effect class: the heuristic domain wins over the instruction-level
     * default, because it is the more specific (and more conservative) fact.
     */
    public SideEffectClass getSideEffectClass() {
        switch (domain) {
            case REFLECTION:
            case METHOD_HANDLE:
                return SideEffectClass.REFLECTION;
            case IO:
            case SERIALIZATION:
                return SideEffectClass.IO;
            case CLASS_LOADING:
                return SideEffectClass.CLASS_LOADING;
            default:
                return kind.getDefaultClass();
        }
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append('#').append(id).append(' ').append(kind).append(" @").append(bci);
        if (owner != null) {
            sb.append(' ').append(owner).append('.').append(name);
            if (descriptor != null) {
                sb.append(descriptor);
            }
        }
        if (domain != HeuristicDomain.NONE) {
            sb.append(" [").append(domain).append(']');
        }
        if (!orderingDependencies.isEmpty()) {
            sb.append(" after=").append(orderingDependencies);
        }
        return sb.toString();
    }
}
