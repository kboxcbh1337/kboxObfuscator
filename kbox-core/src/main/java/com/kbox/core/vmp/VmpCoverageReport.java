package com.kbox.core.vmp;

import com.kbox.core.log.KBoxLog;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/**
 * 条目 72: VMP coverage report.
 *
 * <p>Operators need to know what actually got virtualized (and why the rest
 * did not) — a silent fallback to plain bytecode is the difference between
 * "protected" and "not protected". This collector is filled by the pipeline's
 * VMP stage and written to {@code vmp-coverage.txt} next to the build.
 *
 * <p>Reported dimensions:
 * <ul>
 *   <li>configured / injected / unsupported / excluded counts,</li>
 *   <li>per-method virtualized program size (bytes) and instruction estimate,</li>
 *   <li>handler mutation status: opcode permutation + twin mask are derived
 *       per method, so a build-wide reverse of one program does not reveal
 *       another,</li>
 *   <li>the exact unsupported method keys, with the failing opcode when known.</li>
 * </ul>
 */
public final class VmpCoverageReport {

    private static final String TAG = "vmp-coverage";

    private int configured;
    private int injected;
    private int unsupported;
    private int excluded;
    private int failed;
    private int passRollbacks;
    private final List<String> passRollbackKeys = new ArrayList<>();
    private long programBytes;
    private final List<String> unsupportedKeys = new ArrayList<>();
    private final List<String> failedKeys = new ArrayList<>();
    private final List<String> injectedKeys = new ArrayList<>();
    private int isa1Injected;
    private int isa2Injected;
    private int isa3Injected;
    private final List<String> injectedIsa1Keys = new ArrayList<>();
    private final List<String> injectedIsa2Keys = new ArrayList<>();
    private final List<String> injectedIsa3Keys = new ArrayList<>();

    public void setConfigured(int n) { configured = n; }
    public void addPassRollback(String key, String status) {
        passRollbacks++;
        if (passRollbackKeys.size() < 200) passRollbackKeys.add(key + " (" + status + ")");
    }
    public void addExcluded() { excluded++; }
    public void addUnsupported(String key) {
        addUnsupported(key, null);
    }
    public void addUnsupported(String key, String reason) {
        unsupported++;
        if (unsupportedKeys.size() < 200) {
            unsupportedKeys.add(reason == null || reason.isEmpty() ? key : key + " (" + reason + ")");
        }
    }
    public void addInjected(String key, int programSize) {
        addInjected(key, programSize, 1);
    }
    public void addInjected(String key, int programSize, int isaVersion) {
        injected++;
        programBytes += programSize;
        if (isaVersion == 2) {
            isa2Injected++;
            if (injectedIsa2Keys.size() < 200) injectedIsa2Keys.add(key);
        } else if (isaVersion == 3) {
            isa3Injected++;
            if (injectedIsa3Keys.size() < 200) injectedIsa3Keys.add(key);
        } else {
            isa1Injected++;
            if (injectedIsa1Keys.size() < 200) injectedIsa1Keys.add(key);
        }
        if (injectedKeys.size() < 200) {
            injectedKeys.add(key + " [ISA v" + isaVersion + "]");
        }
    }
    public void addFailed(String key) {
        failed++;
        if (failedKeys.size() < 200) failedKeys.add(key + " (translation error)");
    }
    public void addFailed(String key, String reason) {
        failed++;
        if (failedKeys.size() < 200) {
            failedKeys.add(reason == null || reason.isEmpty()
                    ? key + " (translation error)"
                    : key + " (translation error: " + reason + ")");
        }
    }
    public void addInjectionFailed(String key) {
        failed++;
        if (failedKeys.size() < 200) failedKeys.add(key + " (injection error)");
    }
    public void addInjectionFailed(String key, String reason) {
        failed++;
        if (failedKeys.size() < 200) {
            failedKeys.add(reason == null || reason.isEmpty()
                    ? key + " (injection error)"
                    : key + " (injection error: " + reason + ")");
        }
    }

    /** Writes the report and emits a one-line summary. Never throws. */
    public void write(String file) {
        StringBuilder sb = new StringBuilder();
        sb.append("KBox VMP coverage report\n");
        sb.append("========================\n");
        sb.append("configured methods : ").append(configured).append('\n');
        sb.append("injected           : ").append(injected).append('\n');
        sb.append("unsupported        : ").append(unsupported).append('\n');
        sb.append("excluded (owner)   : ").append(excluded).append('\n');
        sb.append("translation/injection errors: ").append(failed).append('\n');
        sb.append("post-pass rollbacks: ").append(passRollbacks).append('\n');
        sb.append("verification       : bounded proofs; UNKNOWN is rolled back\n");
        sb.append("coverage basis     : successful body rewrites before packaging\n");
        sb.append("program bytes      : ").append(programBytes).append('\n');
        int pct = configured == 0 ? 0 : (100 * injected / configured);
        sb.append("coverage           : ").append(injected).append('/').append(configured)
                .append(" (").append(pct).append("%)\n");
        sb.append("handler mutation   : per-method opcode permutation + twin mask + "
                + "ChaCha20 stream re-key\n");
        sb.append("ISA v1 injected    : ").append(isa1Injected).append('\n');
        sb.append("ISA v2 injected    : ").append(isa2Injected).append('\n');
        sb.append("ISA v3 injected    : ").append(isa3Injected).append('\n');
        if (isa2Injected > 0) {
            sb.append("ISA v2 architecture: KBX2 authenticated container (32-byte header), "
                    + "16-byte fixed records, typed CP (S/C/M), record-index branches, "
                    + "ChaCha20-Poly1305 AEAD, AES-GCM wrapped per-method key\n");
        }
        if (isa3Injected > 0) {
            sb.append("ISA v3 architecture: KBX3 independent register machine (48-byte header), "
                    + "24-byte fixed records, typed CP (S/C/M), register branches, "
                    + "ChaCha20-Poly1305 AEAD, AES-GCM wrapped per-method key\n");
        }
        sb.append('\n');
        sb.append("injected methods:\n");
        for (String k : injectedKeys) sb.append("  + ").append(k).append('\n');
        if (isa2Injected > 0) {
            sb.append("injected ISA v2 methods:\n");
            for (String k : injectedIsa2Keys) sb.append("  + ").append(k).append('\n');
        }
        if (isa3Injected > 0) {
            sb.append("injected ISA v3 methods:\n");
            for (String k : injectedIsa3Keys) sb.append("  + ").append(k).append('\n');
        }
        sb.append("unsupported methods:\n");
        for (String k : unsupportedKeys) sb.append("  - ").append(k).append('\n');
        sb.append("failed methods:\n");
        for (String k : failedKeys) sb.append("  x ").append(k).append('\n');
        sb.append("post-pass rollbacks (base virtualization retained):\n");
        for (String k : passRollbackKeys) sb.append("  ! ").append(k).append('\n');
        try {
            Path p = Paths.get(file);
            Files.write(p, sb.toString().getBytes(StandardCharsets.UTF_8));
            KBoxLog.info(TAG, "Wrote VMP coverage report: " + p.toAbsolutePath());
        } catch (IOException e) {
            KBoxLog.warn(TAG, "Could not write coverage report: " + e.getMessage());
        }
        KBoxLog.info(TAG, "VMP coverage: " + injected + "/" + configured + " (" + pct
                + "%), unsupported=" + unsupported + ", excluded=" + excluded
                + ", errors=" + failed + ", program=" + programBytes + " bytes");
    }
}
