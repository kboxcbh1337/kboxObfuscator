package com.kbox.core.report;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * NextGen20261220: single source of truth for capability claims. The registry is
 * static data — it does not infer status from the presence of code, because a
 * class existing is not evidence that its behavior was validated.
 *
 * <p>Rules enforced by {@link #validate()}:
 * <ul>
 *   <li>ids are unique and non-empty;</li>
 *   <li>every non-{@code PLANNED}/{@code UNSUPPORTED} entry names evidence;</li>
 *   <li>statuses are never silently upgraded by callers (the registry is
 *       immutable after class initialization).</li>
 * </ul>
 */
public final class CapabilityRegistry {

    private static final Map<String, Capability> BY_ID = new LinkedHashMap<>();

    private CapabilityRegistry() {}

    private static void add(String id, String name, CapabilityStatus status,
                            String evidence, String boundary) {
        Capability c = new Capability(id, name, status, evidence, boundary);
        if (BY_ID.put(id, c) != null) {
            throw new IllegalStateException("duplicate capability id: " + id);
        }
    }

    static {
        add("vmp.core", "VMP shared interpreter", CapabilityStatus.UNIT_TESTED,
                "VmpMethodInjectorRegressionTest", "single interpreter, per-method data diversity only");
        add("vmp.switch", "VMP switch lowering", CapabilityStatus.UNIT_TESTED,
                "VmpSwitchLoweringTest", "lowered onto ISA; 1024-key cap");
        add("vmp.multiarray", "VMP 1-2 dim MULTIANEWARRAY", CapabilityStatus.UNIT_TESTED,
                "VmpSwitchLoweringTest", "3+ dims rejected");
        add("vmp.heterogeneous", "Heterogeneous VM 2.0", CapabilityStatus.UNIT_TESTED,
                "VmpTranslatorV2Test + VmpTranslatorV3Test (distinct stack vs register ISAs)", "V3 boundaries documented; full VM2 verifier/benchmark pending");
        add("vmp.coverageReport", "VMP coverage report", CapabilityStatus.IMPLEMENTED,
                "VmpCoverageReport", "counts successful body rewrites");
        add("jnic.translate", "JNIC Java->native", CapabilityStatus.INTEGRATION_TESTED,
                "JnicV4TypedAbiTest (GCC + real JNI load)", "requires local C toolchain");
        add("jnic.coverageReport", "JNIC coverage report", CapabilityStatus.UNIT_TESTED,
                "JnicCoverageReportTest + JnicV4TypedAbiTest", "current-OS only");
        add("jnic.crossPlatform", "JNIC multi-platform matrix", CapabilityStatus.BLOCKED,
                "", "no ARM64/Android toolchain on this host");
        add("crypto.hkdfRfc", "RFC 5869 HKDF-SHA256", CapabilityStatus.UNIT_TESTED,
                "HkdfTest (RFC A.1-A.3 vectors)", "new derivations; legacy runtime KDF unchanged");
        add("crypto.hkdf", "HKDF-SHA256", CapabilityStatus.UNIT_TESTED,
                "KbnlAeadRegressionTest", "extract is not RFC 5869");
        add("crypto.aead", "ChaCha20-Poly1305 container", CapabilityStatus.UNIT_TESTED,
                "KbnlAeadRegressionTest", "container layer only");
        add("crypto.stringAead", "AEAD string encryption", CapabilityStatus.PLANNED,
                "", "strings still AES-CTR by default");
        add("integrity.sha256", "Jar integrity hash", CapabilityStatus.IMPLEMENTED,
                "IntegrityChecker", "boot-time check");
        add("shield.pe", "kboXShield PE packer", CapabilityStatus.IMPLEMENTED,
                "kbox-shield", "ARM64 not supported");
        add("pipeline.build", "Maven build", CapabilityStatus.VERIFIED,
                "clean install 2026-12-18", "local repo settings required");
        add("tests.unit", "Unit tests", CapabilityStatus.VERIFIED,
                "surefire (kbox-core) + JnicV4TypedAbiTest + PumpConfigTest", "does not replace integration runs");
        add("tests.differential", "Differential protection tests", CapabilityStatus.IMPLEMENTED,
                "tools/allmax", "script-driven, not CI-gated yet");
        add("tests.integration", "Pipeline integration test", CapabilityStatus.INTEGRATION_TESTED,
                "VmpPipelineIntegrationTest", "single fixture, Java 8 profile");
        add("report.build", "Unified protection report", CapabilityStatus.INTEGRATION_TESTED,
                "ProtectionReportTest + VmpPipelineIntegrationTest", "all announced stages recorded");
        add("report.stagePlanCheck", "Stage count self-check", CapabilityStatus.UNIT_TESTED,
                "StagePlanCheckTest + e2e", "compares declared denominator with announced count");
        add("report.stageRecorder", "Automatic stage recording", CapabilityStatus.UNIT_TESTED,
                "StageRecorderTest", "keys are normalized ASCII, bounded to 40 chars");
        add("cfg.analysis", "CFG dominance/loop analysis", CapabilityStatus.UNIT_TESTED,
                "CfgAnalysisTest", "conservative exceptional-edge model");
        add("cfg.dispatcher", "Whole-method CFG edge dispatcher", CapabilityStatus.UNIT_TESTED,
                "CfgGraphDispatcherTest", "rejects handlers/switches/monitors/ctors");
        add("cfg.threading", "CFG branch threading", CapabilityStatus.UNIT_TESTED,
                "CfgObfuscatorTest", "conservative eligibility gates");
        add("pump.framework", "NextGen20261220 pump enhancement layer", CapabilityStatus.UNIT_TESTED,
                "PumpConfigTest + PumpTechnologyIntegrationTest", "default-off; per-tech applicability and verification required");
        add("pump.analysis", "Pump graph and compatibility analysis", CapabilityStatus.UNIT_TESTED,
                "PumpTechnologyIntegrationTest", "bounded structural/reflection/JNI facts; no dynamic proof");
        add("pump.sce", "Pump SCE bounded verification", CapabilityStatus.UNIT_TESTED,
                "SmtVerifier/CorrectnessRegressionTest + differential e2e", "arbitrary program equivalence is undecidable");
        add("pump.bdi.sra", "Pump BDI/SRA structural metrics", CapabilityStatus.IMPLEMENTED,
                "pump-analysis-report.txt", "diagnostic fingerprints, not a secrecy proof");
    }

    /** Immutable snapshot, ordered by insertion. */
    public static List<Capability> all() {
        return Collections.unmodifiableList(new ArrayList<>(BY_ID.values()));
    }

    public static Capability get(String id) {
        return BY_ID.get(id);
    }

    /** Throws when a claim is internally inconsistent. Used by tests. */
    public static void validate() {
        for (Capability c : BY_ID.values()) {
            if (c.id == null || c.id.trim().isEmpty()) {
                throw new IllegalStateException("empty capability id");
            }
            if (c.status != CapabilityStatus.PLANNED
                    && c.status != CapabilityStatus.UNSUPPORTED
                    && c.status != CapabilityStatus.BLOCKED
                    && (c.evidence == null || c.evidence.trim().isEmpty())) {
                throw new IllegalStateException("missing evidence for " + c.id);
            }
        }
    }

    /** Human-readable table for reports and the GUI. */
    public static String renderText() {
        StringBuilder sb = new StringBuilder();
        sb.append("KBox Obfuscator NextGen20261220 capability status\n");
        sb.append("===================================\n");
        for (Capability c : BY_ID.values()) {
            sb.append(String.format("%-22s %-18s %s\n", c.id, c.status, c.name));
            if (c.evidence != null && !c.evidence.isEmpty()) {
                sb.append("    evidence: ").append(c.evidence).append('\n');
            }
            if (c.boundary != null && !c.boundary.isEmpty()) {
                sb.append("    boundary: ").append(c.boundary).append('\n');
            }
        }
        return sb.toString();
    }
}
