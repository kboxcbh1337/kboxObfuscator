package com.kbox.isr.analysis.effect;

/** Kind of an observable effect emitted by {@link EffectIr}. */
public enum EffectKind {
    FIELD_READ(SideEffectClass.HEAP_STATE, false, false),
    FIELD_WRITE(SideEffectClass.HEAP_STATE, true, false),
    STATIC_FIELD_READ(SideEffectClass.GLOBAL_STATE, false, false),
    STATIC_FIELD_WRITE(SideEffectClass.GLOBAL_STATE, true, false),
    VIRTUAL_CALL(SideEffectClass.GLOBAL_STATE, false, true),
    SPECIAL_CALL(SideEffectClass.GLOBAL_STATE, false, true),
    STATIC_CALL(SideEffectClass.GLOBAL_STATE, false, true),
    INTERFACE_CALL(SideEffectClass.GLOBAL_STATE, false, true),
    DYNAMIC_CALL(SideEffectClass.GLOBAL_STATE, false, true),
    ALLOCATION(SideEffectClass.HEAP_STATE, true, false),
    ARRAY_READ(SideEffectClass.HEAP_STATE, false, false),
    ARRAY_WRITE(SideEffectClass.HEAP_STATE, true, false),
    THROW(SideEffectClass.EXCEPTION, false, false),
    MONITOR_ENTER(SideEffectClass.SYNCHRONIZATION, false, false),
    MONITOR_EXIT(SideEffectClass.SYNCHRONIZATION, false, false),
    CLASS_LITERAL_LOAD(SideEffectClass.CLASS_LOADING, false, false);

    private final SideEffectClass defaultClass;
    private final boolean write;
    private final boolean call;

    EffectKind(SideEffectClass defaultClass, boolean write, boolean call) {
        this.defaultClass = defaultClass;
        this.write = write;
        this.call = call;
    }

    public SideEffectClass getDefaultClass() {
        return defaultClass;
    }

    public boolean isWrite() {
        return write;
    }

    public boolean isCall() {
        return call;
    }

    public boolean isFieldAccess() {
        return this == FIELD_READ || this == FIELD_WRITE
                || this == STATIC_FIELD_READ || this == STATIC_FIELD_WRITE;
    }
}
