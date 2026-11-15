package com.kbox.isr.jsil;

import com.kbox.isr.analysis.type.IsrType;
import com.kbox.isr.graph.ExecutionState;

import java.util.Arrays;
import java.util.List;

/**
 * P6 self-test for JSIL object interoperability.
 *
 * <p>No JUnit: every assertion prints [PASS] / [FAIL] and the process exits
 * with code 1 when anything fails. The fixtures are real JDK objects and
 * arrays, so primitive narrowing, array faults, reference identity and monitor
 * reentrancy are compared against the host JVM instead of against a model.</p>
 */
public final class IsrJsailSelfTest {

    private static int passCount;
    private static int failCount;

    public static void main(String[] args) {
        run("jsil-identity", new Body() {
            public void run() throws Exception {
                testIdentity();
            }
        });
        run("jsil-identity-determinism", new Body() {
            public void run() throws Exception {
                testIdentityDeterminism();
            }
        });
        run("jsil-registry-lifetime", new Body() {
            public void run() throws Exception {
                testRegistryLifetime();
            }
        });
        run("jsil-registry-weak", new Body() {
            public void run() throws Exception {
                testRegistryWeak();
            }
        });
        run("jsil-registry-intern", new Body() {
            public void run() throws Exception {
                testRegistryIntern();
            }
        });
        run("array-allocate", new Body() {
            public void run() throws Exception {
                testArrayAllocate();
            }
        });
        run("array-load-primitive", new Body() {
            public void run() throws Exception {
                testArrayLoadPrimitive();
            }
        });
        run("array-store-primitive", new Body() {
            public void run() throws Exception {
                testArrayStorePrimitive();
            }
        });
        run("array-faults", new Body() {
            public void run() throws Exception {
                testArrayFaults();
            }
        });
        run("array-reference", new Body() {
            public void run() throws Exception {
                testArrayReference();
            }
        });
        run("array-copy", new Body() {
            public void run() throws Exception {
                testArrayCopy();
            }
        });
        run("sync-basic", new Body() {
            public void run() throws Exception {
                testSyncBasic();
            }
        });
        run("sync-contention", new Body() {
            public void run() throws Exception {
                testSyncContention();
            }
        });
        run("sync-handle", new Body() {
            public void run() throws Exception {
                testSyncHandle();
            }
        });
        run("sync-thread", new Body() {
            public void run() throws Exception {
                testSyncThread();
            }
        });
        run("value-identity", new Body() {
            public void run() throws Exception {
                testValueIdentity();
            }
        });
        run("result-model", new Body() {
            public void run() throws Exception {
                testResultModel();
            }
        });

        System.out.println("ISR-X P6 SelfTest: PASS=" + passCount + " FAIL=" + failCount);
        if (failCount > 0) {
            System.exit(1);
        }
    }

    // ------------------------------------------------------------------
    // Identity and registry
    // ------------------------------------------------------------------

    private static void testIdentity() {
        ReferenceRegistry registry = new ReferenceRegistry();
        Object host = new Object();
        ObjectIdentity first = registry.register(
                IsrType.object("java/lang/Object"), host);
        ObjectIdentity second = registry.register(
                IsrType.object("java/lang/Object"), host);

        check(first.sameIdentity(second), "strong registration interns the host");
        check(first.equals(second), "identity equality follows handle");
        checkEquals(first.hashCode(), second.hashCode(), "identity hash follows handle");
        checkEquals(1, registry.getEntryCount(), "one entry after interning");
        checkEquals(1, registry.getStrongCount(), "one strong entry");
        checkEquals(0, registry.getWeakCount(), "no weak entry");
        checkEquals(1L, first.getHandle(), "first handle is 1");
        checkEquals(registry.getRegistryId(), first.getRegistryId(),
                "identity records its registry");
        checkEquals("java/lang/Object", first.getType().getInternalName(),
                "identity records the static type");
        checkEquals(-1, first.getAllocationBci(), "unknown allocation BCI is -1");
        check(!first.isArray(), "plain object is not an array");

        ObjectIdentity third = registry.register(
                IsrType.object("java/lang/Object"), new Object());
        check(!first.sameIdentity(third), "different hosts have different identities");
        checkEquals(2L, third.getHandle(), "handles are monotonic");
        check(first.compareTo(third) < 0, "identity order follows handles");
        checkEquals(0, first.compareTo(second), "same identity compares equal");

        ObjectIdentity array = registry.register(IsrType.parse("[I"),
                new int[0], ReferenceRegistry.Strength.STRONG, 42);
        check(array.isArray(), "array identity reports ARRAY");
        checkEquals("[I", array.getType().getDescriptor(), "array type descriptor");
        checkEquals(42, array.getAllocationBci(), "allocation BCI is preserved");
    }

    private static void testIdentityDeterminism() {
        ReferenceRegistry left = new ReferenceRegistry();
        ReferenceRegistry right = new ReferenceRegistry();
        Object shared = new Object();

        ObjectIdentity leftId = left.register(IsrType.object("java/lang/Object"), shared);
        ObjectIdentity rightId = right.register(IsrType.object("java/lang/Object"), shared);

        check(left.getRegistryId() != right.getRegistryId(),
                "registries have distinct serial numbers");
        check(!leftId.equals(rightId), "same host in different registries is not equal");
        checkEquals(1L, leftId.getHandle(), "left registry starts at 1");
        checkEquals(1L, rightId.getHandle(), "right registry starts at 1");
        check(leftId.compareTo(rightId) != 0, "cross-registry identities are ordered");
    }

    private static void testRegistryLifetime() {
        ReferenceRegistry registry = new ReferenceRegistry();
        Object host = new Object();
        ObjectIdentity id = registry.register(IsrType.object("java/lang/Object"), host);

        check(registry.isAlive(id), "new handle is alive");
        check(registry.contains(id), "new handle is present");
        check(registry.resolve(id) == host, "resolve returns the host");
        check(registry.identityOf(host) == id, "identityOf finds the canonical handle");
        checkEquals(ReferenceRegistry.State.ALIVE, registry.getState(id),
                "new handle state is ALIVE");

        check(registry.release(id), "release removes the handle");
        check(!registry.isAlive(id), "released handle is not alive");
        check(registry.resolve(id) == null, "released handle resolves to null");
        check(registry.identityOf(host) == null,
                "released host is no longer interned");
        checkEquals(ReferenceRegistry.State.UNKNOWN, registry.getState(id),
                "released handle is unknown");
        check(!registry.release(id), "double release is rejected");
        checkEquals(0, registry.getEntryCount(), "registry is empty");
        checkEquals(0, registry.invalidateAll(), "nothing left to invalidate");
    }

    private static void testRegistryWeak() {
        ReferenceRegistry registry = new ReferenceRegistry();
        Object host = new Object();
        ObjectIdentity weak = registry.register(IsrType.object("java/lang/Object"),
                host, ReferenceRegistry.Strength.WEAK);

        checkEquals(0, registry.getStrongCount(), "weak registration is not strong");
        checkEquals(1, registry.getWeakCount(), "weak registration is counted");
        check(registry.isAlive(weak), "live weak handle is alive");
        check(registry.resolve(weak) == host, "live weak handle resolves");
        check(registry.identityOf(host) == null,
                "weak handles are not interned in the strong map");
        check(registry.reapCollected().isEmpty(), "live weak entry is not reaped");

        Object strongHost = new Object();
        ObjectIdentity strong = registry.register(
                IsrType.object("java/lang/Object"), strongHost);
        check(registry.reapCollected().isEmpty(), "strong entry survives reaping");

        check(registry.dropWeak(weak), "explicit weak drop clears the entry");
        checkEquals(ReferenceRegistry.State.COLLECTED, registry.getState(weak),
                "dropped weak handle is COLLECTED");
        check(!registry.isAlive(weak), "collected weak handle is not alive");
        check(registry.resolve(weak) == null, "collected weak handle resolves to null");
        List<ObjectIdentity> reaped = registry.reapCollected();
        checkEquals(1, reaped.size(), "one collected weak handle is reaped");
        check(reaped.get(0).equals(weak), "reap reports the weak handle");
        check(!registry.contains(weak), "reaped handle is removed");
        check(registry.isAlive(strong), "strong handle is unaffected by reaping");
        check(!registry.dropWeak(strong), "strong handles cannot be dropped weakly");
    }

    private static void testRegistryIntern() {
        ReferenceRegistry registry = new ReferenceRegistry();
        Object host = new Object();
        ObjectIdentity first = registry.intern(IsrType.object("java/lang/Object"), host);
        ObjectIdentity second = registry.intern(IsrType.object("java/lang/Object"), host);

        check(first.equals(second), "intern returns the canonical handle");
        check(registry.identityOf(host).equals(first), "intern updates identityOf");
        checkEquals(1, registry.getEntryCount(), "intern does not duplicate");
        ObjectIdentity other = registry.intern(
                IsrType.object("java/lang/Object"), new Object());
        checkEquals(2, registry.getEntryCount(), "intern adds unknown hosts");
        check(!other.equals(first), "intern distinguishes distinct hosts");
        checkEquals(2, registry.invalidateAll(), "invalidateAll removes all handles");
        check(!registry.isAlive(first), "invalidateAll revokes handles");
        check(!registry.isAlive(other), "invalidateAll revokes every handle");
    }

    // ------------------------------------------------------------------
    // Arrays
    // ------------------------------------------------------------------

    private static void testArrayAllocate() {
        ReferenceRegistry registry = new ReferenceRegistry();
        ArrayBridge bridge = new ArrayBridge(registry);

        InteropResult result = bridge.allocate(IsrType.parse("[I"), 5, 7);
        check(result.isOk(), "int array allocation succeeds");
        ObjectIdentity id = result.getIdentity();
        check(id != null && id.isArray(), "allocation returns an array identity");
        checkEquals("[I", id.getType().getDescriptor(), "allocation keeps the array type");
        checkEquals(7, id.getAllocationBci(), "allocation keeps the BCI");
        Object host = registry.resolve(id);
        check(host instanceof int[], "host object is an int[]");
        checkEquals(5, ((int[]) host).length, "host array length matches");

        InteropResult length = bridge.lengthOf(id);
        check(length.isOk(), "length by identity succeeds");
        checkEquals(5, length.getValue().getIntValue(), "length by identity is 5");
        InteropResult directLength = bridge.length(host);
        checkEquals(5, directLength.getValue().getIntValue(), "length by host is 5");

        InteropResult negative = bridge.allocate(IsrType.parse("[I"), -1);
        check(negative.isFault(InteropResult.FaultKind.NEGATIVE_SIZE),
                "negative length is NEGATIVE_SIZE");
        checkEquals("java/lang/NegativeArraySizeException",
                negative.getExceptionType(), "negative length maps to the JVM type");

        InteropResult notArray = bridge.allocate(IsrType.INT, 1);
        check(notArray.isFault(InteropResult.FaultKind.TYPE_MISMATCH),
                "non-array descriptor is TYPE_MISMATCH");

        InteropResult unresolved = bridge.allocate(
                IsrType.parse("[Ljava/lang/String;"), 2);
        check(unresolved.isFault(InteropResult.FaultKind.UNSUPPORTED_TYPE),
                "object array without a resolver is unsupported");
        check(unresolved.getExceptionType() == null,
                "unsupported type has no JVM exception equivalent");

        ArrayBridge resolved = new ArrayBridge(registry, CLASS_RESOLVER);
        InteropResult strings = resolved.allocate(
                IsrType.parse("[Ljava/lang/String;"), 2);
        check(strings.isOk(), "object array with a resolver succeeds");
        check(registry.resolve(strings.getIdentity()) instanceof String[],
                "resolved host object is a String[]");
    }

    private static void testArrayLoadPrimitive() {
        ReferenceRegistry registry = new ReferenceRegistry();
        ArrayBridge bridge = new ArrayBridge(registry);

        int[] ints = {1, -2, 3};
        checkEquals(ints[1], bridge.load(ints, 1, IsrType.INT)
                .getValue().getIntValue(), "int load matches the host");

        byte[] bytes = {-1, 127};
        checkEquals((int) bytes[0], bridge.load(bytes, 0, IsrType.BYTE)
                .getValue().getIntValue(), "byte load sign-extends like the JVM");

        char[] chars = {'A', '\uffff'};
        checkEquals((int) chars[1], bridge.load(chars, 1, IsrType.CHAR)
                .getValue().getIntValue(), "char load zero-extends");

        short[] shorts = {-2, 300};
        checkEquals((int) shorts[0], bridge.load(shorts, 0, IsrType.SHORT)
                .getValue().getIntValue(), "short load sign-extends");

        boolean[] booleans = {true, false};
        checkEquals(1, bridge.load(booleans, 0, IsrType.BOOLEAN)
                .getValue().getIntValue(), "true loads as 1");
        checkEquals(0, bridge.load(booleans, 1, IsrType.BOOLEAN)
                .getValue().getIntValue(), "false loads as 0");

        long[] longs = {Long.MAX_VALUE, 7L};
        checkEquals(longs[0], bridge.load(longs, 0, IsrType.LONG)
                .getValue().getLongValue(), "long load matches the host");

        float[] floats = {1.5f, -0.25f};
        check(Float.floatToIntBits(floats[1]) == Float.floatToIntBits(
                bridge.load(floats, 1, IsrType.FLOAT).getValue().getFloatValue()),
                "float load matches the host");

        double[] doubles = {2.5d, -3.75d};
        check(Double.doubleToLongBits(doubles[0]) == Double.doubleToLongBits(
                bridge.load(doubles, 0, IsrType.DOUBLE).getValue().getDoubleValue()),
                "double load matches the host");
    }

    private static void testArrayStorePrimitive() {
        ReferenceRegistry registry = new ReferenceRegistry();
        ArrayBridge bridge = new ArrayBridge(registry);

        int[] ints = new int[2];
        check(bridge.store(ints, 0, IsrType.INT, ExecutionState.Value.ofInt(42)).isOk(),
                "int store succeeds");
        checkEquals(42, ints[0], "int store writes the host array");

        byte[] bytes = new byte[1];
        check(bridge.store(bytes, 0, IsrType.BYTE,
                ExecutionState.Value.ofInt(300)).isOk(), "byte store succeeds");
        checkEquals((byte) 300, bytes[0], "byte store truncates like the JVM");

        char[] chars = new char[1];
        check(bridge.store(chars, 0, IsrType.CHAR,
                ExecutionState.Value.ofInt(65)).isOk(), "char store succeeds");
        checkEquals('A', chars[0], "char store truncates to 16 bits");

        short[] shorts = new short[1];
        check(bridge.store(shorts, 0, IsrType.SHORT,
                ExecutionState.Value.ofInt(70000)).isOk(), "short store succeeds");
        checkEquals((short) 70000, shorts[0], "short store truncates like the JVM");

        boolean[] booleans = new boolean[1];
        check(bridge.store(booleans, 0, IsrType.BOOLEAN,
                ExecutionState.Value.ofInt(7)).isOk(), "boolean store succeeds");
        check(booleans[0], "non-zero stores as true");
        bridge.store(booleans, 0, IsrType.BOOLEAN, ExecutionState.Value.ofInt(0));
        check(!booleans[0], "zero stores as false");

        long[] longs = new long[1];
        check(bridge.store(longs, 0, IsrType.LONG,
                ExecutionState.Value.ofLong(1234567890123L)).isOk(), "long store succeeds");
        checkEquals(1234567890123L, longs[0], "long store writes the host array");

        float[] floats = new float[1];
        check(bridge.store(floats, 0, IsrType.FLOAT,
                ExecutionState.Value.ofFloat(1.5f)).isOk(), "float store succeeds");
        check(Float.floatToIntBits(floats[0]) == Float.floatToIntBits(1.5f),
                "float store writes the host array");

        double[] doubles = new double[1];
        check(bridge.store(doubles, 0, IsrType.DOUBLE,
                ExecutionState.Value.ofDouble(2.5d)).isOk(), "double store succeeds");
        check(Double.doubleToLongBits(doubles[0]) == Double.doubleToLongBits(2.5d),
                "double store writes the host array");

        InteropResult wrongKind = bridge.store(ints, 0, IsrType.INT,
                ExecutionState.Value.ofLong(1L));
        check(wrongKind.isFault(InteropResult.FaultKind.TYPE_MISMATCH),
                "wrong value kind is TYPE_MISMATCH");
    }

    private static void testArrayFaults() {
        ReferenceRegistry registry = new ReferenceRegistry();
        ArrayBridge bridge = new ArrayBridge(registry);
        int[] array = {1, 2};

        InteropResult nullArray = bridge.load(null, 0, IsrType.INT);
        check(nullArray.isFault(InteropResult.FaultKind.NULL_REFERENCE),
                "null array load is NULL_REFERENCE");
        checkEquals("java/lang/NullPointerException", nullArray.getExceptionType(),
                "null array maps to NullPointerException");

        InteropResult notArray = bridge.load(new Object(), 0, IsrType.INT);
        check(notArray.isFault(InteropResult.FaultKind.TYPE_MISMATCH),
                "non-array host is TYPE_MISMATCH");

        InteropResult low = bridge.load(array, -1, IsrType.INT);
        check(low.isFault(InteropResult.FaultKind.INDEX_OUT_OF_BOUNDS),
                "negative index is INDEX_OUT_OF_BOUNDS");
        checkEquals("java/lang/ArrayIndexOutOfBoundsException",
                low.getExceptionType(), "index fault maps to the JVM type");

        InteropResult high = bridge.load(array, 2, IsrType.INT);
        check(high.isFault(InteropResult.FaultKind.INDEX_OUT_OF_BOUNDS),
                "index == length is INDEX_OUT_OF_BOUNDS");

        InteropResult wrongLoad = bridge.load(array, 0, IsrType.LONG);
        check(wrongLoad.isFault(InteropResult.FaultKind.TYPE_MISMATCH),
                "load with the wrong primitive kind is TYPE_MISMATCH");

        InteropResult objectOnPrimitive = bridge.load(
                new String[]{"a"}, 0, IsrType.INT);
        check(objectOnPrimitive.isFault(InteropResult.FaultKind.TYPE_MISMATCH),
                "primitive load from a reference array is TYPE_MISMATCH");

        InteropResult nullValue = bridge.store(array, 0, IsrType.INT, null);
        check(nullValue.isFault(InteropResult.FaultKind.TYPE_MISMATCH),
                "null Value is TYPE_MISMATCH");

        InteropResult wrongStore = bridge.store(array, 0, IsrType.INT,
                ExecutionState.Value.ofDouble(1.0d));
        check(wrongStore.isFault(InteropResult.FaultKind.TYPE_MISMATCH),
                "store with the wrong value kind is TYPE_MISMATCH");

        InteropResult length = bridge.length(new Object());
        check(length.isFault(InteropResult.FaultKind.TYPE_MISMATCH),
                "length of a non-array is TYPE_MISMATCH");
    }

    private static void testArrayReference() {
        ReferenceRegistry registry = new ReferenceRegistry();
        ArrayBridge bridge = new ArrayBridge(registry);
        String[] strings = {"a", "b"};

        InteropResult first = bridge.load(strings, 0, IsrType.object("java/lang/Object"));
        check(first.isOk() && first.getValue().getKind()
                == ExecutionState.Value.Kind.REF, "reference load returns REF");
        checkEquals("Ljava/lang/String;", first.getValue().getRefType(),
                "reference load records the runtime type");
        ObjectIdentity firstId = (ObjectIdentity) first.getValue().getRefToken();
        check(registry.resolve(firstId) == strings[0],
                "reference token resolves to the host element");

        InteropResult again = bridge.load(strings, 0, IsrType.object("java/lang/Object"));
        check(first.getValue().sameReference(again.getValue()),
                "the same element gets the same identity token");
        checkEquals(1, registry.getEntryCount(), "canonical identity is not duplicated");

        InteropResult stored = bridge.store(strings, 1,
                IsrType.object("java/lang/Object"),
                ExecutionState.Value.ofRef("c", "Ljava/lang/String;"));
        check(stored.isOk(), "reference store accepts a raw host token");
        checkEquals("c", strings[1], "reference store writes the host array");

        InteropResult nullStore = bridge.store(strings, 0,
                IsrType.object("java/lang/Object"), ExecutionState.Value.nullValue());
        check(nullStore.isOk(), "null store succeeds");
        check(strings[0] == null, "null store writes null");
        InteropResult nullLoad = bridge.load(strings, 0,
                IsrType.object("java/lang/Object"));
        check(nullLoad.getValue().isNull(), "null element loads as NULL");

        InteropResult mismatch = bridge.store(strings, 1,
                IsrType.object("java/lang/Object"),
                ExecutionState.Value.ofRef(Integer.valueOf(5), "Ljava/lang/Integer;"));
        check(mismatch.isFault(InteropResult.FaultKind.ARRAY_STORE),
                "incompatible reference is ARRAY_STORE");
        checkEquals("java/lang/ArrayStoreException", mismatch.getExceptionType(),
                "ARRAY_STORE maps to the JVM type");
        checkEquals("c", strings[1], "failed store leaves the array unchanged");

        Object[] objects = new Object[1];
        check(bridge.store(objects, 0, IsrType.object("java/lang/Object"),
                ExecutionState.Value.ofRef(Integer.valueOf(5),
                        "Ljava/lang/Integer;")).isOk(),
                "Object[] accepts any reference");
        InteropResult integer = bridge.load(objects, 0,
                IsrType.object("java/lang/Object"));
        checkEquals("Ljava/lang/Integer;", integer.getValue().getRefType(),
                "loaded element type is the runtime type");

        Object temp = new Object();
        ObjectIdentity released = registry.register(
                IsrType.object("java/lang/Object"), temp);
        registry.release(released);
        InteropResult dead = bridge.store(objects, 0,
                IsrType.object("java/lang/Object"),
                ExecutionState.Value.ofRef(released, "Ljava/lang/Object;"));
        check(dead.isFault(InteropResult.FaultKind.INVALID_HANDLE),
                "released identity token is INVALID_HANDLE");
    }

    private static void testArrayCopy() {
        ReferenceRegistry registry = new ReferenceRegistry();
        ArrayBridge bridge = new ArrayBridge(registry);

        int[] source = {1, 2, 3, 4, 5};
        int[] destination = new int[5];
        check(bridge.copy(source, 0, destination, 0, 5).isOk(), "int copy succeeds");
        check(Arrays.equals(source, destination), "int copy matches the host");

        int[] overlapping = {1, 2, 3, 4, 5};
        check(bridge.copy(overlapping, 0, overlapping, 1, 4).isOk(),
                "overlapping copy succeeds");
        check(Arrays.equals(new int[]{1, 1, 2, 3, 4}, overlapping),
                "overlapping copy matches System.arraycopy");

        InteropResult nullCopy = bridge.copy(null, 0, destination, 0, 1);
        check(nullCopy.isFault(InteropResult.FaultKind.NULL_REFERENCE),
                "null copy is NULL_REFERENCE");

        InteropResult kindCopy = bridge.copy(source, 0, new long[5], 0, 5);
        check(kindCopy.isFault(InteropResult.FaultKind.ARRAY_STORE),
                "primitive kind mismatch is ARRAY_STORE");
        checkEquals("java/lang/ArrayStoreException", kindCopy.getExceptionType(),
                "kind mismatch maps to ArrayStoreException");

        InteropResult bounds = bridge.copy(source, -1, destination, 0, 1);
        check(bounds.isFault(InteropResult.FaultKind.INDEX_OUT_OF_BOUNDS),
                "out-of-bounds copy is INDEX_OUT_OF_BOUNDS");
        checkEquals("java/lang/IndexOutOfBoundsException", bounds.getExceptionType(),
                "copy bounds map to IndexOutOfBoundsException");

        String[] strings = {"a", "b"};
        Object[] objects = new Object[2];
        check(bridge.copy(strings, 0, objects, 0, 2).isOk(),
                "reference array copy succeeds");
        check("a".equals(objects[0]) && "b".equals(objects[1]),
                "reference copy matches the host");

        Object[] mixed = {"x", Integer.valueOf(1)};
        String[] target = new String[2];
        InteropResult storeCopy = bridge.copy(mixed, 0, target, 0, 2);
        check(storeCopy.isFault(InteropResult.FaultKind.ARRAY_STORE),
                "incompatible reference copy is ARRAY_STORE");

        InteropResult first = bridge.allocate(IsrType.parse("[I"), 3);
        InteropResult second = bridge.allocate(IsrType.parse("[I"), 3);
        int[] firstHost = (int[]) registry.resolve(first.getIdentity());
        firstHost[0] = 7;
        firstHost[1] = 8;
        firstHost[2] = 9;
        check(bridge.copyByHandle(first.getIdentity(), 0, second.getIdentity(), 0, 3).isOk(),
                "copy by identity succeeds");
        check(Arrays.equals(firstHost,
                (int[]) registry.resolve(second.getIdentity())),
                "copy by identity writes the destination handle");
    }

    // ------------------------------------------------------------------
    // Monitors
    // ------------------------------------------------------------------

    private static void testSyncBasic() {
        ReferenceRegistry registry = new ReferenceRegistry();
        SyncBridge sync = new SyncBridge(registry);
        ObjectIdentity monitor = registry.register(
                IsrType.object("java/lang/Object"), new Object());

        check(!sync.isHeld(monitor), "new monitor is not held");
        checkEquals(0, sync.getHoldCount(monitor), "new monitor has hold count 0");
        checkEquals(-1L, sync.getOwner(monitor), "new monitor has no owner");

        check(sync.enter(monitor, 1).isOk(), "first enter succeeds");
        check(sync.isHeld(monitor), "entered monitor is held");
        checkEquals(1, sync.getHoldCount(monitor), "first enter sets hold count 1");
        checkEquals(1L, sync.getOwner(monitor), "first enter records the owner");

        check(sync.enter(monitor, 1).isOk(), "reentrant enter succeeds");
        checkEquals(2, sync.getHoldCount(monitor), "reentrant enter increments");
        checkEquals(1, sync.getMonitorCount(), "reentrant enter uses one monitor");

        check(sync.exit(monitor, 1).isOk(), "first exit succeeds");
        checkEquals(1, sync.getHoldCount(monitor), "first exit decrements");
        check(sync.exit(monitor, 1).isOk(), "final exit succeeds");
        check(!sync.isHeld(monitor), "final exit releases the monitor");
        checkEquals(0, sync.getMonitorCount(), "no monitor remains");

        InteropResult unbalanced = sync.exit(monitor, 1);
        check(unbalanced.isFault(InteropResult.FaultKind.ILLEGAL_MONITOR_STATE),
                "unmatched exit is ILLEGAL_MONITOR_STATE");
        checkEquals("java/lang/IllegalMonitorStateException",
                unbalanced.getExceptionType(), "unmatched exit maps to the JVM type");

        InteropResult nullEnter = sync.enter(null, 1);
        check(nullEnter.isFault(InteropResult.FaultKind.NULL_REFERENCE),
                "null monitor enter is NULL_REFERENCE");
        checkEquals("java/lang/NullPointerException", nullEnter.getExceptionType(),
                "null monitor maps to NullPointerException");
    }

    private static void testSyncContention() {
        ReferenceRegistry registry = new ReferenceRegistry();
        SyncBridge sync = new SyncBridge(registry);
        ObjectIdentity first = registry.register(
                IsrType.object("java/lang/Object"), new Object());
        ObjectIdentity second = registry.register(
                IsrType.object("java/lang/Object"), new Object());
        ObjectIdentity third = registry.register(
                IsrType.object("java/lang/Object"), new Object());

        check(sync.enter(first, 1).isOk(), "owner 1 acquires the monitor");
        InteropResult blocked = sync.enter(first, 2);
        check(blocked.isFault(InteropResult.FaultKind.WOULD_BLOCK),
                "owner 2 would block");
        check(blocked.getExceptionType() == null,
                "WOULD_BLOCK has no JVM exception equivalent");
        check(blocked.getMessage().contains("owned by 1"),
                "WOULD_BLOCK explains the owner");
        checkEquals(1L, sync.getOwner(first), "rejected enter does not steal ownership");
        checkEquals(1, sync.getHoldCount(first), "rejected enter does not recurse");

        check(sync.exit(first, 1).isOk(), "owner 1 releases the monitor");
        check(sync.enter(first, 2).isOk(), "owner 2 acquires after release");

        check(sync.enter(second, 1).isOk(), "owner 1 acquires a second monitor");
        check(sync.enter(second, 1).isOk(), "owner 1 reenters the second monitor");
        check(sync.enter(third, 1).isOk(), "owner 1 acquires a third monitor");
        checkEquals(2, sync.getOwnedMonitorCount(1), "owner 1 owns two monitors");
        checkEquals(2, sync.releaseAll(1), "releaseAll releases owner 1 monitors");
        checkEquals(0, sync.getOwnedMonitorCount(1), "owner 1 owns nothing after releaseAll");
        checkEquals(1, sync.getMonitorCount(), "owner 2 monitor survives releaseAll");
        check(sync.exit(first, 2).isOk(), "owner 2 still holds its own monitor");
        InteropResult afterRelease = sync.exit(second, 1);
        check(afterRelease.isFault(InteropResult.FaultKind.ILLEGAL_MONITOR_STATE),
                "exit after releaseAll is ILLEGAL_MONITOR_STATE");
    }

    private static void testSyncHandle() {
        ReferenceRegistry registry = new ReferenceRegistry();
        SyncBridge sync = new SyncBridge(registry);
        ObjectIdentity released = registry.register(
                IsrType.object("java/lang/Object"), new Object());
        registry.release(released);

        InteropResult enter = sync.enter(released, 1);
        check(enter.isFault(InteropResult.FaultKind.INVALID_HANDLE),
                "enter on a released handle is INVALID_HANDLE");
        checkEquals("java/lang/IllegalStateException", enter.getExceptionType(),
                "invalid handle maps to IllegalStateException");

        InteropResult exit = sync.exit(released, 1);
        check(exit.isFault(InteropResult.FaultKind.INVALID_HANDLE),
                "exit on a released handle is INVALID_HANDLE");

        ObjectIdentity weak = registry.register(IsrType.object("java/lang/Object"),
                new Object(), ReferenceRegistry.Strength.WEAK);
        registry.dropWeak(weak);
        InteropResult collected = sync.enter(weak, 1);
        check(collected.isFault(InteropResult.FaultKind.INVALID_HANDLE),
                "enter on a collected weak handle is INVALID_HANDLE");
    }

    private static void testSyncThread() {
        ReferenceRegistry registry = new ReferenceRegistry();
        SyncBridge sync = new SyncBridge(registry);
        ObjectIdentity monitor = registry.register(
                IsrType.object("java/lang/Object"), new Object());
        long current = SyncBridge.currentThreadToken();

        check(current > 0, "current thread token is positive");
        check(sync.enter(monitor).isOk(), "default enter uses the current thread");
        checkEquals(current, sync.getOwner(monitor), "current thread owns the monitor");
        check(sync.enter(monitor).isOk(), "current thread reenters");
        checkEquals(2, sync.getHoldCount(monitor), "current thread hold count is 2");
        check(sync.exit(monitor).isOk(), "first default exit succeeds");
        check(sync.exit(monitor).isOk(), "second default exit succeeds");
        check(!sync.isHeld(monitor), "default exits release the monitor");
    }

    // ------------------------------------------------------------------
    // Value and result models
    // ------------------------------------------------------------------

    private static void testValueIdentity() {
        ReferenceRegistry registry = new ReferenceRegistry();
        Object host = new Object();
        ObjectIdentity identity = registry.intern(
                IsrType.object("java/lang/Object"), host);
        ExecutionState.Value first = ExecutionState.Value.ofRef(identity,
                "Ljava/lang/Object;");
        ExecutionState.Value second = ExecutionState.Value.ofRef(identity,
                "Ljava/lang/Object;");

        check(first.sameReference(second), "identical identity tokens compare equal");
        check(first.getRefToken() == identity, "identity is the reference token");
        checkEquals("Ljava/lang/Object;", first.getRefType(),
                "reference type metadata is preserved");

        ObjectIdentity other = registry.intern(
                IsrType.object("java/lang/Object"), new Object());
        ExecutionState.Value third = ExecutionState.Value.ofRef(other,
                "Ljava/lang/Object;");
        check(!first.sameReference(third), "different identities do not alias");

        ExecutionState.Value nullOne = ExecutionState.Value.nullValue();
        ExecutionState.Value nullTwo = ExecutionState.Value.nullValue();
        check(nullOne.sameReference(nullTwo), "null equals null");
        check(!nullOne.sameReference(first), "null does not alias a reference");
        check(!first.sameReference(nullOne), "a reference does not alias null");
    }

    private static void testResultModel() {
        InteropResult empty = InteropResult.ok();
        check(empty.isOk() && !empty.isFault(), "empty OK result");
        check(empty.getValue() == null && empty.getIdentity() == null,
                "empty OK has no payload");

        InteropResult value = InteropResult.ok(ExecutionState.Value.ofInt(3));
        check(value.isOk(), "value OK result");
        checkEquals(3, value.getValue().getIntValue(), "value OK payload");

        InteropResult identity = InteropResult.ok(new ReferenceRegistry().register(
                IsrType.object("java/lang/Object"), new Object()));
        check(identity.isOk() && identity.getIdentity() != null,
                "identity OK payload");

        InteropResult fault = InteropResult.fault(
                InteropResult.FaultKind.NULL_REFERENCE,
                "java/lang/NullPointerException", "boom");
        check(fault.isFault(), "fault result reports FAULT");
        check(fault.isFault(InteropResult.FaultKind.NULL_REFERENCE),
                "fault kind is preserved");
        checkEquals("java/lang/NullPointerException", fault.getExceptionType(),
                "fault exception type is preserved");
        checkEquals("boom", fault.getMessage(), "fault message is preserved");
        check(fault.toString().contains("NULL_REFERENCE"),
                "fault text names the fault kind");
    }

    // ------------------------------------------------------------------
    // Harness
    // ------------------------------------------------------------------

    private static final ArrayBridge.ComponentResolver CLASS_RESOLVER =
            new ArrayBridge.ComponentResolver() {
                public Class<?> resolve(String descriptor) {
                    if (descriptor == null) {
                        return null;
                    }
                    String name = descriptor;
                    if (name.startsWith("L") && name.endsWith(";")) {
                        name = name.substring(1, name.length() - 1);
                    } else if (!name.startsWith("[")) {
                        return null;
                    }
                    try {
                        return Class.forName(name.replace('/', '.'));
                    } catch (ClassNotFoundException ex) {
                        return null;
                    }
                }
            };

    private interface Body {
        void run() throws Exception;
    }

    private static void run(String name, Body body) {
        try {
            body.run();
        } catch (Throwable t) {
            failCount++;
            System.out.println("[FAIL] " + name + ": unexpected " + t);
            t.printStackTrace(System.out);
        }
    }

    private static void check(boolean ok, String what) {
        if (ok) {
            passCount++;
            System.out.println("[PASS] " + what);
        } else {
            failCount++;
            System.out.println("[FAIL] " + what);
        }
    }

    private static void checkEquals(long expected, long actual, String what) {
        check(expected == actual, what + " (expected=" + expected
                + ", actual=" + actual + ")");
    }

    private static void checkEquals(Object expected, Object actual, String what) {
        boolean ok = expected == null ? actual == null : expected.equals(actual);
        check(ok, what + " (expected=" + expected + ", actual=" + actual + ")");
    }
}
