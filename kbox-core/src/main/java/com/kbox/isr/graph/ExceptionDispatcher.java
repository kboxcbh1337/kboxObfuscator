package com.kbox.isr.graph;

import com.kbox.isr.frontend.IsrMethod;

import java.util.List;

/**
 * Resolves an exception type to an exception-table handler.
 *
 * <p>The dispatcher follows the JVM rule that entries are searched in table
 * order and the first entry whose protected range contains the throw site and
 * whose caught type matches wins. Without a {@link TypeResolver} only exact type
 * names match, which is the honest default: P5 has no class hierarchy model. A
 * {@code null} caught type (finally / any) always matches.</p>
 */
public final class ExceptionDispatcher {

    /** Outcome of one dispatch query. */
    public enum Outcome {
        /** A handler covers the throw site. */
        HANDLED,
        /** The method has a table but no entry covers the site. */
        ESCAPED,
        /** The method has no exception table at all. */
        NO_HANDLER_TABLE
    }

    /** Optional hierarchy knowledge used for subtype matching. */
    public interface TypeResolver {
        boolean isSubtype(String thrownType, String handlerType);
    }

    /** Result of one dispatch query. */
    public static final class Result {
        private final Outcome outcome;
        private final int handlerBci;
        private final String matchedType;
        private final String thrownType;
        private final String reason;

        private Result(Outcome outcome, int handlerBci, String matchedType,
                       String thrownType, String reason) {
            this.outcome = outcome;
            this.handlerBci = handlerBci;
            this.matchedType = matchedType;
            this.thrownType = thrownType;
            this.reason = reason;
        }

        public Outcome getOutcome() {
            return outcome;
        }

        public boolean isHandled() {
            return outcome == Outcome.HANDLED;
        }

        public int getHandlerBci() {
            return handlerBci;
        }

        /** Caught type of the matching entry, or {@code null} for any. */
        public String getMatchedType() {
            return matchedType;
        }

        public String getThrownType() {
            return thrownType;
        }

        public String getReason() {
            return reason;
        }

        @Override
        public String toString() {
            return outcome + (isHandled() ? " -> " + handlerBci + " ("
                    + (matchedType == null ? "any" : matchedType) + ")" : " ("
                    + reason + ")");
        }
    }

    private ExceptionDispatcher() {
    }

    public static Result dispatch(IsrMethod method, int throwBci, String thrownType) {
        return dispatch(method, throwBci, thrownType, null);
    }

    /**
     * Finds the handler for {@code thrownType} thrown at {@code throwBci}.
     *
     * @param thrownType internal name, or {@code null} when unknown (only an
     *                   {@code any} handler can match then)
     * @param resolver   optional subtype oracle; may be {@code null}
     */
    public static Result dispatch(IsrMethod method, int throwBci, String thrownType,
                                  TypeResolver resolver) {
        if (method == null) {
            throw new IllegalArgumentException("method must not be null");
        }
        List<IsrMethod.TryCatch> table = method.getExceptionTable();
        if (table.isEmpty()) {
            return new Result(Outcome.NO_HANDLER_TABLE, -1, null, thrownType,
                    "method has no exception handler");
        }
        for (int i = 0; i < table.size(); i++) {
            IsrMethod.TryCatch entry = table.get(i);
            if (throwBci < entry.getStartBci() || throwBci >= entry.getEndBci()) {
                continue;
            }
            String handlerType = entry.getType();
            if (handlerType == null) {
                return new Result(Outcome.HANDLED, entry.getHandlerBci(), null,
                        thrownType, "caught by an any handler");
            }
            if (thrownType == null) {
                continue;
            }
            if (handlerType.equals(thrownType)) {
                return new Result(Outcome.HANDLED, entry.getHandlerBci(),
                        handlerType, thrownType, "exact type match");
            }
            if (resolver != null && resolver.isSubtype(thrownType, handlerType)) {
                return new Result(Outcome.HANDLED, entry.getHandlerBci(),
                        handlerType, thrownType, "subtype match");
            }
        }
        return new Result(Outcome.ESCAPED, -1, null, thrownType,
                "no handler covers bci " + throwBci + " for "
                        + (thrownType == null ? "an unknown type" : thrownType));
    }
}
