package com.kbox.isr.frontend;

/**
 * Raised when a class file cannot be parsed or violates the ISR-X frontend
 * contract. This is a checked exception on purpose: callers must decide
 * explicitly between "skip this class" and "fail the build".
 */
public final class IsrClassFormatException extends Exception {

    private static final long serialVersionUID = 1L;

    public IsrClassFormatException(String message) {
        super(message);
    }

    public IsrClassFormatException(String message, Throwable cause) {
        super(message, cause);
    }
}
