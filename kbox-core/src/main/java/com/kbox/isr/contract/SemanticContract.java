package com.kbox.isr.contract;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Semantic preservation contract of one method.
 *
 * <p>A contract is sealed from a baseline {@link SemanticDigest}. Sealing turns
 * every digest fact into a clause whose expected value is the baseline value.
 * Verification compares a candidate digest clause by clause and reports each
 * result, so a failure names the exact category and fact instead of only
 * reporting "digest mismatch".</p>
 *
 * <p>Categories may be lowered from {@link Enforcement#ENFORCED} to
 * {@link Enforcement#OBSERVED} by an explicit declaration at seal time. Only
 * shape categories (control and dependency) are relaxable: signature,
 * exception behaviour, effect profile, effect targets and identity profile are
 * core semantic clauses and can never be exempted.</p>
 */
public final class SemanticContract {

    /** How a clause is treated during verification. */
    public enum Enforcement {
        /** A mismatch fails the verification. */
        ENFORCED,
        /** A mismatch is recorded and reported but does not fail. */
        OBSERVED
    }

    /** Contract state derived from the baseline digest state. */
    public enum Status {
        /** Baseline digest is usable: clauses were sealed. */
        SEALED,
        /** Baseline method has no code: nothing can be (or needs to be) proven. */
        NOT_APPLICABLE,
        /** Baseline model was incomplete: sealing is refused. */
        INCOMPLETE
    }

    /** Overall verification outcome. */
    public enum Outcome {
        /** Every enforced clause matched. */
        PASS,
        /** At least one enforced clause failed or is missing. */
        FAIL,
        /** Verification could not be performed (no sealed contract / unusable candidate). */
        NOT_PROVEN
    }

    /** Categories that must always be enforced. */
    private static final Set<SemanticDigest.Category> CORE_CATEGORIES =
            EnumSet.of(SemanticDigest.Category.SIGNATURE,
                    SemanticDigest.Category.EXCEPTIONS,
                    SemanticDigest.Category.EFFECT_PROFILE,
                    SemanticDigest.Category.EFFECT_TARGETS,
                    SemanticDigest.Category.IDENTITY_PROFILE);

    /** One obligation of a sealed contract. */
    public static final class Clause {
        private final SemanticDigest.Category category;
        private final String id;
        private final Enforcement enforcement;
        private final String expected;

        Clause(SemanticDigest.Category category, String id,
               Enforcement enforcement, String expected) {
            this.category = category;
            this.id = id;
            this.enforcement = enforcement;
            this.expected = expected;
        }

        public SemanticDigest.Category getCategory() {
            return category;
        }

        public String getId() {
            return id;
        }

        public Enforcement getEnforcement() {
            return enforcement;
        }

        public String getExpected() {
            return expected;
        }

        @Override
        public String toString() {
            return category + "|" + id + "|" + enforcement + "|" + expected;
        }
    }

    /** Outcome of one clause of a verification. */
    public static final class ClauseResult {

        /** Per-clause result. */
        public enum Result {
            /** Enforced fact matched. */
            PASS,
            /** Enforced fact differed or was missing. */
            FAIL,
            /** Observed-only fact differed; recorded, not enforced. */
            IGNORED
        }

        private final String clauseId;
        private final SemanticDigest.Category category;
        private final Enforcement enforcement;
        private final String expected;
        private final String actual;
        private final Result result;

        ClauseResult(Clause clause, String actual, Result result) {
            this.clauseId = clause.getId();
            this.category = clause.getCategory();
            this.enforcement = clause.getEnforcement();
            this.expected = clause.getExpected();
            this.actual = actual;
            this.result = result;
        }

        public String getClauseId() {
            return clauseId;
        }

        public SemanticDigest.Category getCategory() {
            return category;
        }

        public Enforcement getEnforcement() {
            return enforcement;
        }

        public String getExpected() {
            return expected;
        }

        /** Candidate value, or {@code null} when the candidate has no such fact. */
        public String getActual() {
            return actual;
        }

        public Result getResult() {
            return result;
        }

        @Override
        public String toString() {
            return clauseId + " " + category + " " + enforcement + " " + result
                    + " expected=" + expected + " actual=" + actual;
        }
    }

    /** Immutable result of verifying one candidate digest. */
    public static final class Verification {
        private final Outcome outcome;
        private final List<ClauseResult> results;
        private final List<String> problems;

        Verification(Outcome outcome, List<ClauseResult> results,
                     List<String> problems) {
            this.outcome = outcome;
            this.results = Collections.unmodifiableList(
                    new ArrayList<ClauseResult>(results));
            this.problems = Collections.unmodifiableList(
                    new ArrayList<String>(problems));
        }

        public Outcome getOutcome() {
            return outcome;
        }

        public boolean isPassed() {
            return outcome == Outcome.PASS;
        }

        public List<ClauseResult> getResults() {
            return results;
        }

        public List<String> getProblems() {
            return problems;
        }

        public int getFailureCount() {
            int n = 0;
            for (int i = 0; i < results.size(); i++) {
                if (results.get(i).getResult() == ClauseResult.Result.FAIL) {
                    n++;
                }
            }
            return n;
        }

        public int getIgnoredCount() {
            int n = 0;
            for (int i = 0; i < results.size(); i++) {
                if (results.get(i).getResult() == ClauseResult.Result.IGNORED) {
                    n++;
                }
            }
            return n;
        }

        public String format() {
            StringBuilder sb = new StringBuilder();
            int pass = 0;
            for (int i = 0; i < results.size(); i++) {
                if (results.get(i).getResult() == ClauseResult.Result.PASS) {
                    pass++;
                }
            }
            sb.append("VERIFY ").append(outcome)
                    .append(" pass=").append(pass)
                    .append(" fail=").append(getFailureCount())
                    .append(" ignored=").append(getIgnoredCount())
                    .append(" problems=").append(problems.size());
            for (int i = 0; i < results.size(); i++) {
                ClauseResult r = results.get(i);
                sb.append("\nR ").append(r.getClauseId())
                        .append(' ').append(r.getCategory())
                        .append(' ').append(r.getEnforcement())
                        .append(' ').append(r.getResult())
                        .append(" expected=").append(r.getExpected())
                        .append(" actual=").append(r.getActual());
            }
            for (int i = 0; i < problems.size(); i++) {
                sb.append("\n! ").append(problems.get(i));
            }
            return sb.toString();
        }

        @Override
        public String toString() {
            return format();
        }
    }

    private final String methodKey;
    private final SemanticDigest baseline;
    private final Status status;
    private final List<Clause> clauses;
    private final Set<SemanticDigest.Category> observedCategories;

    private SemanticContract(String methodKey, SemanticDigest baseline, Status status,
                             List<Clause> clauses,
                             Set<SemanticDigest.Category> observedCategories) {
        this.methodKey = methodKey;
        this.baseline = baseline;
        this.status = status;
        this.clauses = Collections.unmodifiableList(new ArrayList<Clause>(clauses));
        this.observedCategories = Collections.unmodifiableSet(
                new LinkedHashSet<SemanticDigest.Category>(observedCategories));
    }

    /** Seals a strictly enforced contract. */
    public static SemanticContract seal(SemanticDigest baseline) {
        return seal(baseline, EnumSet.noneOf(SemanticDigest.Category.class));
    }

    /**
     * Seals a contract, lowering the given shape categories to observed-only.
     *
     * @throws IllegalArgumentException when a core category is exempted or the
     *                                  baseline is missing
     */
    public static SemanticContract seal(SemanticDigest baseline,
                                        Set<SemanticDigest.Category> observedOnly) {
        if (baseline == null) {
            throw new IllegalArgumentException("baseline digest is required");
        }
        if (observedOnly == null) {
            throw new IllegalArgumentException("observedOnly set must not be null");
        }
        Set<SemanticDigest.Category> observed =
                EnumSet.noneOf(SemanticDigest.Category.class);
        for (SemanticDigest.Category category : observedOnly) {
            if (category == null) {
                throw new IllegalArgumentException("observedOnly contains null");
            }
            if (CORE_CATEGORIES.contains(category)) {
                throw new IllegalArgumentException("category " + category
                        + " cannot be observed-only: it is a core semantic clause");
            }
            observed.add(category);
        }

        Status status;
        if (baseline.getStatus() == SemanticDigest.Status.OK) {
            status = Status.SEALED;
        } else if (baseline.getStatus() == SemanticDigest.Status.NO_CODE) {
            status = Status.NOT_APPLICABLE;
        } else {
            status = Status.INCOMPLETE;
        }

        List<Clause> clauses = new ArrayList<Clause>();
        if (status == Status.SEALED) {
            List<SemanticDigest.Fact> facts = baseline.getFacts();
            for (int i = 0; i < facts.size(); i++) {
                SemanticDigest.Fact fact = facts.get(i);
                Enforcement enforcement = observed.contains(fact.getCategory())
                        ? Enforcement.OBSERVED : Enforcement.ENFORCED;
                clauses.add(new Clause(fact.getCategory(), fact.getId(),
                        enforcement, fact.getValue()));
            }
        }
        return new SemanticContract(baseline.getMethodKey(), baseline, status,
                clauses, observed);
    }

    // ------------------------------------------------------------------
    // Verification
    // ------------------------------------------------------------------

    /**
     * Verifies a candidate digest against the sealed clauses. Never throws: an
     * unusable candidate yields {@link Outcome#NOT_PROVEN} with the reason.
     */
    public Verification verify(SemanticDigest candidate) {
        List<ClauseResult> results = new ArrayList<ClauseResult>();
        List<String> problems = new ArrayList<String>();

        if (status != Status.SEALED) {
            problems.add("contract status is " + status + ": nothing to prove");
            return new Verification(Outcome.NOT_PROVEN, results, problems);
        }
        if (candidate == null) {
            problems.add("candidate digest is null");
            return new Verification(Outcome.NOT_PROVEN, results, problems);
        }
        if (!methodKey.equals(candidate.getMethodKey())) {
            problems.add("method key mismatch: expected " + methodKey
                    + " but got " + candidate.getMethodKey());
        }

        int failures = 0;
        for (int i = 0; i < clauses.size(); i++) {
            Clause clause = clauses.get(i);
            String actual = candidate.getFactValue(clause.getId());
            ClauseResult.Result result;
            if (clause.getEnforcement() == Enforcement.OBSERVED) {
                if (actual != null && !actual.equals(clause.getExpected())) {
                    problems.add("observed-only difference in " + clause.getId()
                            + ": expected=" + clause.getExpected()
                            + " actual=" + actual);
                }
                if (actual == null) {
                    problems.add("observed-only fact missing in candidate: "
                            + clause.getId());
                }
                result = ClauseResult.Result.IGNORED;
            } else if (actual == null) {
                result = ClauseResult.Result.FAIL;
                problems.add("enforced fact missing in candidate: " + clause.getId());
                failures++;
            } else if (!actual.equals(clause.getExpected())) {
                result = ClauseResult.Result.FAIL;
                problems.add("enforced fact changed: " + clause.getId()
                        + " expected=" + clause.getExpected() + " actual=" + actual);
                failures++;
            } else {
                result = ClauseResult.Result.PASS;
            }
            results.add(new ClauseResult(clause, actual, result));
        }

        if (candidate.getStatus() != SemanticDigest.Status.OK) {
            problems.add("candidate digest status is " + candidate.getStatus()
                    + ": comparison is not proven");
            return new Verification(Outcome.NOT_PROVEN, results, problems);
        }
        if (failures > 0 || !methodKey.equals(candidate.getMethodKey())) {
            return new Verification(Outcome.FAIL, results, problems);
        }
        return new Verification(Outcome.PASS, results, problems);
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    public String getMethodKey() {
        return methodKey;
    }

    public SemanticDigest getBaseline() {
        return baseline;
    }

    public Status getStatus() {
        return status;
    }

    public List<Clause> getClauses() {
        return clauses;
    }

    public int getClauseCount() {
        return clauses.size();
    }

    public int getEnforcedClauseCount() {
        int n = 0;
        for (int i = 0; i < clauses.size(); i++) {
            if (clauses.get(i).getEnforcement() == Enforcement.ENFORCED) {
                n++;
            }
        }
        return n;
    }

    public Set<SemanticDigest.Category> getObservedCategories() {
        return observedCategories;
    }

    public String format() {
        StringBuilder sb = new StringBuilder();
        sb.append("CONTRACT ").append(methodKey).append(' ').append(status)
                .append(" clauses=").append(clauses.size())
                .append(" enforced=").append(getEnforcedClauseCount())
                .append(" sha256=").append(baseline.getHex());
        for (int i = 0; i < clauses.size(); i++) {
            Clause clause = clauses.get(i);
            sb.append("\nC ").append(clause.getId())
                    .append(' ').append(clause.getCategory())
                    .append(' ').append(clause.getEnforcement())
                    .append(" expected=").append(clause.getExpected());
        }
        return sb.toString();
    }

    @Override
    public String toString() {
        return format();
    }
}
