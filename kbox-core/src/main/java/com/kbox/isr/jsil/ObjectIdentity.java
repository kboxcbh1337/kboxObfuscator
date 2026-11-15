package com.kbox.isr.jsil;

import com.kbox.isr.analysis.type.IsrType;

/**
 * Stable identity of one object that crosses the ISR object boundary.
 *
 * <p>Identity is never derived from object contents: two identities are equal
 * only when they come from the same registry and denote the same handle. The
 * owning {@link ReferenceRegistry} allocates handles monotonically, so a handle
 * is deterministic inside one registry and can be used as the token of
 * {@code ExecutionState.Value.ofRef}.</p>
 */
public final class ObjectIdentity implements Comparable<ObjectIdentity> {

    private final long registryId;
    private final long handle;
    private final IsrType type;
    private final int allocationBci;

    ObjectIdentity(long registryId, long handle, IsrType type, int allocationBci) {
        this.registryId = registryId;
        this.handle = handle;
        this.type = type == null ? IsrType.UNKNOWN : type;
        this.allocationBci = allocationBci;
    }

    /** Serial number of the owning registry. */
    public long getRegistryId() {
        return registryId;
    }

    /** Monotonic handle inside the owning registry. */
    public long getHandle() {
        return handle;
    }

    /** Static type recorded when the reference was registered. */
    public IsrType getType() {
        return type;
    }

    /** Allocation BCI when known, otherwise {@code -1}. */
    public int getAllocationBci() {
        return allocationBci;
    }

    public boolean isArray() {
        return type.isArray();
    }

    /** True only for the same registry and the same handle. */
    public boolean sameIdentity(ObjectIdentity other) {
        return other != null && registryId == other.registryId
                && handle == other.handle;
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) {
            return true;
        }
        if (!(obj instanceof ObjectIdentity)) {
            return false;
        }
        ObjectIdentity other = (ObjectIdentity) obj;
        return registryId == other.registryId && handle == other.handle;
    }

    @Override
    public int hashCode() {
        return (int) (31L * registryId + handle);
    }

    @Override
    public int compareTo(ObjectIdentity other) {
        if (registryId != other.registryId) {
            return registryId < other.registryId ? -1 : 1;
        }
        if (handle != other.handle) {
            return handle < other.handle ? -1 : 1;
        }
        return 0;
    }

    @Override
    public String toString() {
        return "obj#" + handle + "@r" + registryId + ":" + type.getDescriptor();
    }
}
