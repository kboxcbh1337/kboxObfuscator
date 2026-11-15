package com.kbox.isr.analysis.type;

import com.kbox.isr.frontend.IsrClassFile;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Subtype relation over the classes that are actually known to the analysis.
 *
 * <p>No class path, jar or runtime class loader is consulted. When a walk of
 * the known hierarchy reaches a type outside the provided universe the result
 * is {@link Relation#UNKNOWN} instead of a guess; only a completed walk that
 * never leaves the known universe can prove {@link Relation#NOT_SUBTYPE}.</p>
 *
 * <p>{@code java/lang/Object} is always the root of the universe.</p>
 */
public final class TypeHierarchy {

    /** Tri-state result of a subtype question. */
    public enum Relation {
        SUBTYPE, NOT_SUBTYPE, UNKNOWN
    }

    private static final String OBJECT = "java/lang/Object";

    private final Map<String, String> superOf;
    private final Map<String, List<String>> interfacesOf;

    private TypeHierarchy(Map<String, String> superOf,
                          Map<String, List<String>> interfacesOf) {
        this.superOf = Collections.unmodifiableMap(superOf);
        this.interfacesOf = Collections.unmodifiableMap(interfacesOf);
    }

    /** Mutable accumulator; use one builder per class-path universe. */
    public static final class Builder {
        private final Map<String, String> superOf = new HashMap<String, String>();
        private final Map<String, List<String>> interfacesOf =
                new HashMap<String, List<String>>();

        public Builder() {
            superOf.put(OBJECT, null);
            interfacesOf.put(OBJECT, Collections.<String>emptyList());
        }

        public Builder add(IsrClassFile cf) {
            return add(cf.getName(), cf.getSuperName(), cf.getInterfaces());
        }

        public Builder add(String name, String superName, List<String> interfaces) {
            if (name == null) {
                return this;
            }
            superOf.put(name, superName);
            List<String> copy = new ArrayList<String>();
            if (interfaces != null) {
                copy.addAll(interfaces);
            }
            interfacesOf.put(name, Collections.unmodifiableList(copy));
            return this;
        }

        public TypeHierarchy build() {
            return new TypeHierarchy(superOf, interfacesOf);
        }
    }

    public int getKnownTypeCount() {
        return superOf.size();
    }

    public boolean isKnown(String internalName) {
        return internalName != null && superOf.containsKey(internalName);
    }

    /** Recorded super type, or {@code null} for Object / unknown types. */
    public String getSuperName(String internalName) {
        return superOf.get(internalName);
    }

    public List<String> getInterfaces(String internalName) {
        List<String> list = interfacesOf.get(internalName);
        return list == null ? Collections.<String>emptyList() : list;
    }

    /**
     * Answers {@code sub <: sup} using only the known universe.
     */
    public Relation isSubtype(String sub, String sup) {
        if (sub == null || sup == null) {
            return Relation.UNKNOWN;
        }
        if (sub.equals(sup)) {
            return isKnown(sub) ? Relation.SUBTYPE : Relation.UNKNOWN;
        }
        if (!isKnown(sub)) {
            return Relation.UNKNOWN;
        }
        if (OBJECT.equals(sup)) {
            return Relation.SUBTYPE;
        }

        Set<String> seen = new HashSet<String>();
        Deque<String> queue = new ArrayDeque<String>();
        queue.add(sub);
        seen.add(sub);
        boolean leftUniverse = false;

        while (!queue.isEmpty()) {
            String current = queue.poll();
            String superName = superOf.get(current);
            if (superName == null) {
                if (!OBJECT.equals(current)) {
                    leftUniverse = true;
                }
            } else if (superName.equals(sup)) {
                return Relation.SUBTYPE;
            } else if (seen.add(superName)) {
                if (isKnown(superName)) {
                    queue.add(superName);
                } else {
                    leftUniverse = true;
                }
            }

            List<String> ifaces = interfacesOf.get(current);
            if (ifaces != null) {
                for (int i = 0; i < ifaces.size(); i++) {
                    String iface = ifaces.get(i);
                    if (iface.equals(sup)) {
                        return Relation.SUBTYPE;
                    }
                    if (seen.add(iface)) {
                        if (isKnown(iface)) {
                            queue.add(iface);
                        } else {
                            leftUniverse = true;
                        }
                    }
                }
            }
        }
        return leftUniverse ? Relation.UNKNOWN : Relation.NOT_SUBTYPE;
    }
}
