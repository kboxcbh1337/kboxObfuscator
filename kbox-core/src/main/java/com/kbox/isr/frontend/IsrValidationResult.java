package com.kbox.isr.frontend;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Machine-readable result of frontend validation.
 *
 * <p>Errors are structural or semantic violations that must stop the class from
 * entering an ISR-X backend. Warnings are preserved-but-notable facts (unknown
 * attributes, untested class-file versions, missing bytecode offsets). Info
 * records deliberate degradations such as skipped ASM verification for legacy
 * subroutines.</p>
 */
public final class IsrValidationResult {

    public enum Severity {
        INFO,
        WARNING,
        ERROR
    }

    /** One validation finding. */
    public static final class Issue {
        private final Severity severity;
        private final String code;
        private final String className;
        private final String memberName;
        private final String memberDesc;
        private final int bci;
        private final String message;

        Issue(Severity severity, String code, String className, String memberName,
              String memberDesc, int bci, String message) {
            this.severity = severity;
            this.code = code;
            this.className = className;
            this.memberName = memberName;
            this.memberDesc = memberDesc;
            this.bci = bci;
            this.message = message;
        }

        public Severity getSeverity() {
            return severity;
        }

        public String getCode() {
            return code;
        }

        public String getClassName() {
            return className;
        }

        public String getMemberName() {
            return memberName;
        }

        public String getMemberDesc() {
            return memberDesc;
        }

        public int getBci() {
            return bci;
        }

        public String getMessage() {
            return message;
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append(severity).append(' ').append(code);
            if (className != null) {
                sb.append(" [").append(className);
                if (memberName != null) {
                    sb.append('.').append(memberName)
                            .append(memberDesc == null ? "" : memberDesc);
                }
                sb.append(']');
            }
            if (bci >= 0) {
                sb.append(" @").append(bci);
            }
            sb.append(": ").append(message);
            return sb.toString();
        }
    }

    private final String className;
    private final List<Issue> issues = new ArrayList<Issue>();

    public IsrValidationResult(String className) {
        this.className = className;
    }

    public String getClassName() {
        return className;
    }

    public void add(Severity severity, String code, String memberName,
                    String memberDesc, int bci, String message) {
        issues.add(new Issue(severity, code, className, memberName, memberDesc,
                bci, message));
    }

    public void addInfo(String code, String message) {
        add(Severity.INFO, code, null, null, -1, message);
    }

    public void addWarning(String code, String message) {
        add(Severity.WARNING, code, null, null, -1, message);
    }

    public void addError(String code, String message) {
        add(Severity.ERROR, code, null, null, -1, message);
    }

    public boolean hasErrors() {
        return errorCount() > 0;
    }

    public int errorCount() {
        return count(Severity.ERROR);
    }

    public int warningCount() {
        return count(Severity.WARNING);
    }

    public int infoCount() {
        return count(Severity.INFO);
    }

    private int count(Severity severity) {
        int n = 0;
        for (int i = 0; i < issues.size(); i++) {
            if (issues.get(i).getSeverity() == severity) {
                n++;
            }
        }
        return n;
    }

    public List<Issue> getIssues() {
        return Collections.unmodifiableList(issues);
    }

    /** Single-line verdict, e.g. {@code PASS com/x/A: 0 errors, 1 warning}. */
    public String summary() {
        return (hasErrors() ? "FAIL " : "PASS ") + className + ": "
                + errorCount() + " error(s), " + warningCount() + " warning(s), "
                + infoCount() + " info";
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder(summary());
        for (int i = 0; i < issues.size(); i++) {
            sb.append('\n').append("  ").append(issues.get(i));
        }
        return sb.toString();
    }
}
