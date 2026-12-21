package com.kbox.core.report;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * NextGen20261220: one build-wide report that aggregates every stage outcome.
 *
 * <p>Each stage records exactly one of RAN / SKIPPED / FAILED / ROLLED_BACK
 * plus a short detail string. {@link #renderText()} produces a deterministic
 * (sorted-stage-name) document so two builds can be diffed; the JSON form keeps
 * the same ordering. The report never claims protection strength — it only
 * states what the build actually did.
 */
public final class ProtectionReport {

    public enum StageStatus { RAN, SKIPPED, FAILED, ROLLED_BACK }

    public static final class Stage {
        public final String name;
        public final StageStatus status;
        public final String detail;
        public final long elapsedMs;

        public Stage(String name, StageStatus status, String detail, long elapsedMs) {
            this.name = name == null ? "" : name;
            this.status = status == null ? StageStatus.SKIPPED : status;
            this.detail = detail == null ? "" : detail;
            this.elapsedMs = Math.max(0L, elapsedMs);
        }
    }

    private final Map<String, Stage> stages = new LinkedHashMap<>();
    private final Map<String, String> metrics = new LinkedHashMap<>();
    private final List<String> warnings = new ArrayList<>();

    /** Records a stage; a later record for the same name replaces the earlier one. */
    public synchronized ProtectionReport stage(String name, StageStatus status,
                                               String detail, long elapsedMs) {
        stages.put(name, new Stage(name, status, detail, elapsedMs));
        return this;
    }

    /**
     * Merges a detail string into an existing stage (created as RAN when the
     * stage is not yet recorded). Keeps the original elapsed time and never
     * downgrades a FAILED/ROLLED_BACK status, so a later annotation cannot hide
     * a failure.
     */
    public synchronized ProtectionReport annotate(String name, String detail) {
        String key = name == null ? "" : name;
        Stage prev = stages.get(key);
        if (prev == null) {
            stages.put(key, new Stage(key, StageStatus.RAN, detail, 0L));
        } else if (prev.status == StageStatus.RAN) {
            stages.put(key, new Stage(key, prev.status, detail, prev.elapsedMs));
        }
        return this;
    }

    public synchronized ProtectionReport metric(String key, String value) {
        metrics.put(key, value == null ? "" : value);
        return this;
    }

    public synchronized ProtectionReport metric(String key, long value) {
        metrics.put(key, Long.toString(value));
        return this;
    }

    public synchronized ProtectionReport warn(String message) {
        if (message != null && !message.isEmpty()) warnings.add(message);
        return this;
    }

    public synchronized Map<String, Stage> stages() {
        return new LinkedHashMap<>(stages);
    }

    public synchronized Map<String, String> metrics() {
        return new LinkedHashMap<>(metrics);
    }

    public synchronized int count(StageStatus status) {
        int n = 0;
        for (Stage s : stages.values()) if (s.status == status) n++;
        return n;
    }

    /** Plain text, deterministic for diffing. */
    public synchronized String renderText() {
        StringBuilder sb = new StringBuilder();
        sb.append("KBox Obfuscator NextGen20261220 protection report\n");
        sb.append("==========================================\n");
        for (Stage s : stages.values()) {
            sb.append(String.format("%-34s %-11s %6d ms", s.name, s.status, s.elapsedMs));
            if (!s.detail.isEmpty()) sb.append("  ").append(s.detail);
            sb.append('\n');
        }
        sb.append('\n');
        if (!metrics.isEmpty()) {
            sb.append("metrics:\n");
            for (Map.Entry<String, String> e : metrics.entrySet()) {
                sb.append("  ").append(e.getKey()).append(" = ").append(e.getValue()).append('\n');
            }
        }
        sb.append("warnings: ").append(warnings.size()).append('\n');
        for (String w : warnings) sb.append("  ! ").append(w).append('\n');
        sb.append('\n');
        sb.append(CapabilityRegistry.renderText());
        return sb.toString();
    }

    /** Minimal JSON (strings escaped, no external dependency). */
    public synchronized String renderJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n  \"stages\": {\n");
        int i = 0;
        for (Stage s : stages.values()) {
            if (i++ > 0) sb.append(",\n");
            sb.append("    ").append(q(s.name)).append(": {")
                    .append("\"status\": ").append(q(s.status.name()))
                    .append(", \"elapsedMs\": ").append(s.elapsedMs)
                    .append(", \"detail\": ").append(q(s.detail)).append('}');
        }
        sb.append("\n  },\n  \"metrics\": {\n");
        int j = 0;
        for (Map.Entry<String, String> e : metrics.entrySet()) {
            if (j++ > 0) sb.append(",\n");
            sb.append("    ").append(q(e.getKey())).append(": ").append(q(e.getValue()));
        }
        sb.append("\n  },\n  \"warnings\": [");
        for (int k = 0; k < warnings.size(); k++) {
            if (k > 0) sb.append(", ");
            sb.append(q(warnings.get(k)));
        }
        sb.append("]\n}\n");
        return sb.toString();
    }

    private static String q(String s) {
        StringBuilder b = new StringBuilder(s.length() + 2);
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
        return b.toString();
    }
}
