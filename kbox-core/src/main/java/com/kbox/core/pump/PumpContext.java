package com.kbox.core.pump;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.config.ProtectionConfig;

/** Shared context and real applicability decisions for pump transforms. */
public final class PumpContext {
    public final ClassGraph graph;
    public final ProtectionConfig cfg;

    public PumpContext(ClassGraph graph, ProtectionConfig cfg) {
        if (graph == null) throw new IllegalArgumentException("graph");
        if (cfg == null) throw new IllegalArgumentException("cfg");
        this.graph = graph;
        this.cfg = cfg;
    }

    public boolean requested(String id) {
        if (!cfg.isPumpEnabled()) return false;
        switch (id) {
            case "SPT": return cfg.isPumpSpt();
            case "DFT": return cfg.isPumpDft();
            case "TSC": return cfg.isPumpTsc();
            case "OSC": return cfg.isPumpOsc();
            case "CRC": return cfg.isPumpCrc();
            case "EOC": return cfg.isPumpEoc();
            case "MSC": return cfg.isPumpMsc();
            case "MSE": return cfg.isPumpMse();
            case "CGO": return cfg.isPumpCgo();
            case "SCE": return cfg.isPumpSce();
            case "PGM": return cfg.isPumpPgm();
            case "SRA": return cfg.isPumpSra();
            case "ACF": return cfg.isPumpAcf();
            case "BDI": return cfg.isPumpBdi();
            default: return false;
        }
    }
}