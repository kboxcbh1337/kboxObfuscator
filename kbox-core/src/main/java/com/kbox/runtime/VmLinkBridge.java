package com.kbox.runtime;

/**
 * Cross-VM call seam. Independent VM engines attempt this bridge before
 * falling back to JVM reflection. A handled call runs the target engine and
 * couples both heterogeneous states without holding two monitors at once.
 */
public final class VmLinkBridge {
    private VmLinkBridge() {}

    /** Identity sentinel for "target method is not virtualized". */
    public static final Object NOT_HANDLED = new Object();

    public static final int KIND_VIRTUAL = 0x74;
    public static final int KIND_SPECIAL = 0x75;
    public static final int KIND_STATIC = 0x76;
    public static final int KIND_INTERFACE = 0x77;

    public static Object invoke(String callerOwner, String callerName, String callerDesc,
                                Object callerState, int invokeKind,
                                Class<?> cpOwner, String name, String desc,
                                Object receiver, Object[] args) throws Throwable {
        HeteroVmpRuntime.HeteroMethod target;
        if (invokeKind == KIND_STATIC) {
            target = VmLinkRegistry.findExact(cpOwner, name, desc);
        } else if (invokeKind == KIND_SPECIAL) {
            target = VmLinkRegistry.findExact(cpOwner, name, desc);
        } else if (invokeKind == KIND_VIRTUAL || invokeKind == KIND_INTERFACE) {
            target = VmLinkRegistry.findVirtual(cpOwner, name, desc, receiver);
        } else {
            return NOT_HANDLED;
        }
        if (target == null) return NOT_HANDLED;
        HeteroVmpRuntime.HeteroMethod caller = callerState instanceof HeteroVmpRuntime.HeteroMethod
                ? (HeteroVmpRuntime.HeteroMethod) callerState
                : VmLinkRegistry.findExact(callerOwner, callerName, callerDesc);
        return HeteroVmpRuntime.executeLinked(target, caller, receiver, args);
    }
}
