package com.kbox.isr.jsil;

import com.kbox.isr.analysis.type.IsrType;

import java.lang.ref.WeakReference;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Handle table for references that cross the ISR object boundary.
 *
 * <p>Every registered host object receives one canonical {@link ObjectIdentity}
 * per registry (strong entries are interned by host identity). Strong entries
 * keep the host object alive; weak entries only hold a {@link WeakReference},
 * so the registry never extends an object's lifetime. A weak entry that was
 * collected (by the JVM or by an explicit {@link #dropWeak}) is reported by
 * {@link #reapCollected()}.</p>
 *
 * <p>All methods are synchronized: the registry is intended to be shared by the
 * interpreter and by host callbacks.</p>
 */
public final class ReferenceRegistry {

    private static final AtomicLong REGISTRY_SEQUENCE = new AtomicLong();

    /** How strongly the registry holds a host object. */
    public enum Strength {
        STRONG,
        WEAK
    }

    /** Lifecycle of one handle. */
    public enum State {
        ALIVE,
        RELEASED,
        COLLECTED,
        /** Unknown or foreign handle. */
        UNKNOWN
    }

    private static final class Entry {
        final ObjectIdentity identity;
        final Strength strength;
        Object strong;
        WeakReference<Object> weak;
        State state;

        Entry(ObjectIdentity identity, Strength strength, Object strong,
              WeakReference<Object> weak) {
            this.identity = identity;
            this.strength = strength;
            this.strong = strong;
            this.weak = weak;
            this.state = State.ALIVE;
        }

        Object peek() {
            return strength == Strength.STRONG ? strong
                    : (weak == null ? null : weak.get());
        }
    }

    private final long registryId;
    private final TreeMap<Long, Entry> entries = new TreeMap<Long, Entry>();
    private final Map<Object, ObjectIdentity> strongByHost =
            new IdentityHashMap<Object, ObjectIdentity>();
    private long nextHandle = 1L;

    public ReferenceRegistry() {
        this.registryId = REGISTRY_SEQUENCE.incrementAndGet();
    }

    public long getRegistryId() {
        return registryId;
    }

    // ------------------------------------------------------------------
    // Registration and lookup
    // ------------------------------------------------------------------

    public synchronized ObjectIdentity register(IsrType type, Object host) {
        return register(type, host, Strength.STRONG, -1);
    }

    public synchronized ObjectIdentity register(IsrType type, Object host,
                                                Strength strength) {
        return register(type, host, strength, -1);
    }

    /**
     * Registers a host object; a strong registration of an already known host
     * returns the existing canonical identity instead of creating a duplicate.
     */
    public synchronized ObjectIdentity register(IsrType type, Object host,
                                                Strength strength,
                                                int allocationBci) {
        if (host == null) {
            throw new IllegalArgumentException("host object must not be null");
        }
        if (strength == null) {
            throw new IllegalArgumentException("strength must not be null");
        }
        if (strength == Strength.STRONG) {
            ObjectIdentity existing = strongByHost.get(host);
            if (existing != null) {
                return existing;
            }
        }
        ObjectIdentity identity = new ObjectIdentity(registryId, nextHandle++,
                type, allocationBci);
        Entry entry = strength == Strength.STRONG
                ? new Entry(identity, Strength.STRONG, host, null)
                : new Entry(identity, Strength.WEAK, null,
                new WeakReference<Object>(host));
        entries.put(Long.valueOf(identity.getHandle()), entry);
        if (strength == Strength.STRONG) {
            strongByHost.put(host, identity);
        }
        return identity;
    }

    /** Registers a strong reference or returns the existing one. */
    public synchronized ObjectIdentity intern(IsrType type, Object host) {
        ObjectIdentity existing = identityOf(host);
        return existing != null ? existing : register(type, host);
    }

    /** Canonical strong identity of a host object, or {@code null}. */
    public synchronized ObjectIdentity identityOf(Object host) {
        if (host == null) {
            return null;
        }
        return strongByHost.get(host);
    }

    /**
     * Host object of a handle. Returns {@code null} for released, collected,
     * foreign or unknown handles; a weak entry whose referent was collected is
     * marked {@link State#COLLECTED} as a side effect.
     */
    public synchronized Object resolve(ObjectIdentity identity) {
        Entry entry = entryOf(identity);
        if (entry == null) {
            return null;
        }
        if (entry.state != State.ALIVE) {
            return null;
        }
        Object host = entry.peek();
        if (host == null && entry.strength == Strength.WEAK) {
            entry.state = State.COLLECTED;
        }
        return host;
    }

    public synchronized boolean isAlive(ObjectIdentity identity) {
        return getState(identity) == State.ALIVE;
    }

    public synchronized State getState(ObjectIdentity identity) {
        Entry entry = entryOf(identity);
        if (entry == null) {
            return State.UNKNOWN;
        }
        if (entry.state == State.ALIVE && entry.strength == Strength.WEAK
                && entry.peek() == null) {
            entry.state = State.COLLECTED;
        }
        return entry.state;
    }

    public synchronized boolean contains(ObjectIdentity identity) {
        return entryOf(identity) != null;
    }

    // ------------------------------------------------------------------
    // Lifetime
    // ------------------------------------------------------------------

    /** Drops the reference and forgets the handle; returns whether it existed. */
    public synchronized boolean release(ObjectIdentity identity) {
        Entry entry = entryOf(identity);
        if (entry == null) {
            return false;
        }
        entries.remove(Long.valueOf(identity.getHandle()));
        if (entry.strength == Strength.STRONG && entry.strong != null) {
            strongByHost.remove(entry.strong);
        }
        entry.state = State.RELEASED;
        entry.strong = null;
        entry.weak = null;
        return true;
    }

    /**
     * Explicitly clears the registry's weak reference. This models a host that
     * drops a weak handle without waiting for GC; a later {@link #reapCollected}
     * reports the handle. Strong handles cannot be dropped weakly.
     */
    public synchronized boolean dropWeak(ObjectIdentity identity) {
        Entry entry = entryOf(identity);
        if (entry == null || entry.strength != Strength.WEAK
                || entry.state != State.ALIVE) {
            return false;
        }
        if (entry.weak != null) {
            entry.weak.clear();
        }
        entry.state = State.COLLECTED;
        return true;
    }

    /**
     * Removes weak entries whose referent was collected (JVM GC or
     * {@link #dropWeak}) and returns their identities in handle order.
     */
    public synchronized List<ObjectIdentity> reapCollected() {
        List<ObjectIdentity> collected = new ArrayList<ObjectIdentity>();
        List<Long> remove = new ArrayList<Long>();
        for (Map.Entry<Long, Entry> e : entries.entrySet()) {
            Entry entry = e.getValue();
            if (entry.strength != Strength.WEAK) {
                continue;
            }
            if (entry.peek() == null) {
                entry.state = State.COLLECTED;
                collected.add(entry.identity);
                remove.add(e.getKey());
            }
        }
        for (Long handle : remove) {
            entries.remove(handle);
        }
        return collected;
    }

    /** Releases every handle; returns how many were removed. */
    public synchronized int invalidateAll() {
        int count = entries.size();
        for (Entry entry : entries.values()) {
            entry.state = State.RELEASED;
            entry.strong = null;
            entry.weak = null;
        }
        entries.clear();
        strongByHost.clear();
        return count;
    }

    // ------------------------------------------------------------------
    // Statistics
    // ------------------------------------------------------------------

    public synchronized int getEntryCount() {
        return entries.size();
    }

    public synchronized int getStrongCount() {
        int count = 0;
        for (Entry entry : entries.values()) {
            if (entry.strength == Strength.STRONG) {
                count++;
            }
        }
        return count;
    }

    public synchronized int getWeakCount() {
        int count = 0;
        for (Entry entry : entries.values()) {
            if (entry.strength == Strength.WEAK) {
                count++;
            }
        }
        return count;
    }

    private Entry entryOf(ObjectIdentity identity) {
        if (identity == null || identity.getRegistryId() != registryId) {
            return null;
        }
        return entries.get(Long.valueOf(identity.getHandle()));
    }

    @Override
    public synchronized String toString() {
        return "ReferenceRegistry[r" + registryId + ", entries=" + entries.size()
                + ", strong=" + getStrongCount() + ", weak=" + getWeakCount() + "]";
    }
}
