package com.kbox.isr.contract;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Integrity validator for sealed contracts and their verification results.
 *
 * <p>The validator never repairs anything. It re-derives the digest hash,
 * re-checks every clause against the baseline facts and re-checks that a
 * verification result is internally consistent, so a tampered or drifted
 * contract is rejected instead of being used as evidence.</p>
 */
public final class ContractValidator {

    /** Structured validation result. */
    public static final class Result {
        private final boolean valid;
        private final List<String> checks;
        private final List<String> problems;

        Result(boolean valid, List<String> checks, List<String> problems) {
            this.valid = valid;
            this.checks = Collections.unmodifiableList(new ArrayList<String>(checks));
            this.problems = Collections.unmodifiableList(new ArrayList<String>(problems));
        }

        public boolean isValid() {
            return valid;
        }

        public List<String> getChecks() {
            return checks;
        }

        public int getCheckCount() {
            return checks.size();
        }

        public List<String> getProblems() {
            return problems;
        }

        public int getProblemCount() {
            return problems.size();
        }

        public String format() {
            StringBuilder sb = new StringBuilder();
            sb.append(valid ? "VALID" : "INVALID")
                    .append(" checks=").append(checks.size())
                    .append(" problems=").append(problems.size());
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

    private ContractValidator() {
    }

    /** Validates the sealed contract against its baseline digest. */
    public static Result validate(SemanticContract contract) {
        List<String> checks = new ArrayList<String>();
        List<String> problems = new ArrayList<String>();
        if (contract == null) {
            problems.add("contract is null");
            return new Result(false, checks, problems);
        }

        SemanticDigest baseline = contract.getBaseline();
        check(checks, problems, "baseline digest is present", baseline != null);
        if (baseline == null) {
            return new Result(false, checks, problems);
        }

        check(checks, problems, "method keys agree",
                contract.getMethodKey().equals(baseline.getMethodKey()));
        check(checks, problems, "contract status matches baseline status",
                expectedStatus(baseline.getStatus()) == contract.getStatus());

        check(checks, problems, "baseline fact ids are unique",
                uniqueFactIds(baseline));
        check(checks, problems, "baseline fact values are present",
                allFactValuesPresent(baseline));
        check(checks, problems, "baseline SHA-256 matches canonical text",
                SemanticDigest.sha256Hex(baseline.getCanonicalText())
                        .equals(baseline.getHex()));

        if (contract.getStatus() == SemanticContract.Status.SEALED) {
            check(checks, problems, "sealed contract has one clause per baseline fact",
                    contract.getClauseCount() == baseline.getFacts().size());
            check(checks, problems, "clause ids are unique", uniqueClauseIds(contract));
            check(checks, problems, "every clause id exists in the baseline",
                    clauseIdsExist(contract, baseline));
            check(checks, problems, "every clause expectation equals the baseline value",
                    clauseExpectationsMatch(contract, baseline));
            check(checks, problems, "core categories are never observed-only",
                    coreCategoriesEnforced(contract));
            check(checks, problems, "sealed contract has at least one enforced clause",
                    contract.getEnforcedClauseCount() > 0);
            check(checks, problems, "every category has at least one clause",
                    everyCategoryCovered(contract));
        } else {
            check(checks, problems, "non-sealed contract has no clauses",
                    contract.getClauseCount() == 0);
        }
        return new Result(problems.isEmpty(), checks, problems);
    }

    /** Validates that a verification result is consistent with its contract. */
    public static Result validateVerification(SemanticContract contract,
                                              SemanticContract.Verification verification) {
        List<String> checks = new ArrayList<String>();
        List<String> problems = new ArrayList<String>();
        check(checks, problems, "contract is present", contract != null);
        check(checks, problems, "verification is present", verification != null);
        if (contract == null || verification == null) {
            return new Result(false, checks, problems);
        }

        List<SemanticContract.ClauseResult> results = verification.getResults();
        boolean allOrNothing = results.size() == contract.getClauseCount()
                || (results.isEmpty()
                && verification.getOutcome() == SemanticContract.Outcome.NOT_PROVEN);
        check(checks, problems,
                "result count equals clause count (or nothing ran)",
                allOrNothing);
        check(checks, problems, "result ids are unique", uniqueResultIds(results));
        check(checks, problems, "result ids all belong to the contract",
                resultIdsExist(contract, results));
        check(checks, problems, "result category and enforcement match the clause",
                resultsMatchClauses(contract, results));
        check(checks, problems, "failed enforced clause forces FAIL",
                !hasEnforcedFailure(results)
                        || verification.getOutcome() == SemanticContract.Outcome.FAIL);
        check(checks, problems, "PASS requires a sealed, fully matching verification",
                verification.getOutcome() != SemanticContract.Outcome.PASS
                        || (contract.getStatus() == SemanticContract.Status.SEALED
                        && !results.isEmpty()
                        && verification.getFailureCount() == 0));

        return new Result(problems.isEmpty(), checks, problems);
    }

    // ------------------------------------------------------------------
    // Checks
    // ------------------------------------------------------------------

    private static void check(List<String> checks, List<String> problems,
                              String description, boolean ok) {
        checks.add((ok ? "PASS " : "FAIL ") + description);
        if (!ok) {
            problems.add(description);
        }
    }

    private static SemanticContract.Status expectedStatus(
            SemanticDigest.Status status) {
        if (status == SemanticDigest.Status.OK) {
            return SemanticContract.Status.SEALED;
        }
        if (status == SemanticDigest.Status.NO_CODE) {
            return SemanticContract.Status.NOT_APPLICABLE;
        }
        return SemanticContract.Status.INCOMPLETE;
    }

    private static boolean uniqueFactIds(SemanticDigest baseline) {
        Set<String> ids = new HashSet<String>();
        for (int i = 0; i < baseline.getFacts().size(); i++) {
            if (!ids.add(baseline.getFacts().get(i).getId())) {
                return false;
            }
        }
        return true;
    }

    private static boolean allFactValuesPresent(SemanticDigest baseline) {
        for (int i = 0; i < baseline.getFacts().size(); i++) {
            if (baseline.getFacts().get(i).getValue() == null) {
                return false;
            }
        }
        return true;
    }

    private static boolean uniqueClauseIds(SemanticContract contract) {
        Set<String> ids = new HashSet<String>();
        for (int i = 0; i < contract.getClauses().size(); i++) {
            if (!ids.add(contract.getClauses().get(i).getId())) {
                return false;
            }
        }
        return true;
    }

    private static boolean clauseIdsExist(SemanticContract contract,
                                          SemanticDigest baseline) {
        for (int i = 0; i < contract.getClauses().size(); i++) {
            if (baseline.getFact(contract.getClauses().get(i).getId()) == null) {
                return false;
            }
        }
        return true;
    }

    private static boolean clauseExpectationsMatch(SemanticContract contract,
                                                   SemanticDigest baseline) {
        for (int i = 0; i < contract.getClauses().size(); i++) {
            SemanticContract.Clause clause = contract.getClauses().get(i);
            SemanticDigest.Fact fact = baseline.getFact(clause.getId());
            if (fact == null || !fact.getValue().equals(clause.getExpected())) {
                return false;
            }
        }
        return true;
    }

    private static boolean coreCategoriesEnforced(SemanticContract contract) {
        for (int i = 0; i < contract.getClauses().size(); i++) {
            SemanticContract.Clause clause = contract.getClauses().get(i);
            boolean core = clause.getCategory() == SemanticDigest.Category.SIGNATURE
                    || clause.getCategory() == SemanticDigest.Category.EXCEPTIONS
                    || clause.getCategory() == SemanticDigest.Category.EFFECT_PROFILE
                    || clause.getCategory() == SemanticDigest.Category.EFFECT_TARGETS
                    || clause.getCategory() == SemanticDigest.Category.IDENTITY_PROFILE;
            if (core && clause.getEnforcement() != SemanticContract.Enforcement.ENFORCED) {
                return false;
            }
        }
        return true;
    }

    private static boolean everyCategoryCovered(SemanticContract contract) {
        Set<SemanticDigest.Category> seen = new HashSet<SemanticDigest.Category>();
        for (int i = 0; i < contract.getClauses().size(); i++) {
            seen.add(contract.getClauses().get(i).getCategory());
        }
        SemanticDigest.Category[] categories = SemanticDigest.Category.values();
        for (int i = 0; i < categories.length; i++) {
            if (!seen.contains(categories[i])) {
                return false;
            }
        }
        return true;
    }

    private static boolean uniqueResultIds(
            List<SemanticContract.ClauseResult> results) {
        Set<String> ids = new HashSet<String>();
        for (int i = 0; i < results.size(); i++) {
            if (!ids.add(results.get(i).getClauseId())) {
                return false;
            }
        }
        return true;
    }

    private static boolean resultIdsExist(SemanticContract contract,
                                          List<SemanticContract.ClauseResult> results) {
        Set<String> clauseIds = new HashSet<String>();
        for (int i = 0; i < contract.getClauses().size(); i++) {
            clauseIds.add(contract.getClauses().get(i).getId());
        }
        for (int i = 0; i < results.size(); i++) {
            if (!clauseIds.contains(results.get(i).getClauseId())) {
                return false;
            }
        }
        return true;
    }

    private static boolean resultsMatchClauses(SemanticContract contract,
                                               List<SemanticContract.ClauseResult> results) {
        for (int i = 0; i < results.size(); i++) {
            SemanticContract.ClauseResult result = results.get(i);
            SemanticContract.Clause clause = findClause(contract, result.getClauseId());
            if (clause == null
                    || clause.getCategory() != result.getCategory()
                    || clause.getEnforcement() != result.getEnforcement()) {
                return false;
            }
        }
        return true;
    }

    private static boolean hasEnforcedFailure(
            List<SemanticContract.ClauseResult> results) {
        for (int i = 0; i < results.size(); i++) {
            SemanticContract.ClauseResult result = results.get(i);
            if (result.getEnforcement() == SemanticContract.Enforcement.ENFORCED
                    && result.getResult() == SemanticContract.ClauseResult.Result.FAIL) {
                return true;
            }
        }
        return false;
    }

    private static SemanticContract.Clause findClause(SemanticContract contract,
                                                      String id) {
        for (int i = 0; i < contract.getClauses().size(); i++) {
            if (contract.getClauses().get(i).getId().equals(id)) {
                return contract.getClauses().get(i);
            }
        }
        return null;
    }
}
