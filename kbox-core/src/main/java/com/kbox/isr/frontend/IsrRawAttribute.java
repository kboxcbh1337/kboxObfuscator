package com.kbox.isr.frontend;

/**
 * A class-file attribute the frontend does not model structurally, kept as its
 * raw payload so no information is lost.
 */
public final class IsrRawAttribute {

    private final String name;
    private final byte[] data;
    private final String owner; // class / field / method / code

    public IsrRawAttribute(String name, byte[] data, String owner) {
        this.name = name == null ? "" : name;
        this.data = data == null ? new byte[0] : data;
        this.owner = owner;
    }

    public String getName() {
        return name;
    }

    /** Raw attribute payload (a fresh copy on every call). */
    public byte[] getData() {
        byte[] copy = new byte[data.length];
        System.arraycopy(data, 0, copy, 0, data.length);
        return copy;
    }

    public int getLength() {
        return data.length;
    }

    /** Where the attribute was found: class, field, method or code. */
    public String getOwner() {
        return owner;
    }

    @Override
    public String toString() {
        return owner + ":" + name + "(" + data.length + " bytes)";
    }
}
