package com.kbox.kx.report;

import com.kbox.kx.config.KxConfig;
import com.kbox.kx.grain.KxGrain;
import com.kbox.kx.status.KxRegistry;
import com.kbox.kx.status.KxStatus;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeSet;

/**
 * 结构化报告：纯 {@code key=value} 文本，供 CLI/GUI 直接解析（不引入 JSON 库）。
 *
 * <p>字段约定：</p>
 * <ul>
 *   <li>{@code level.kx-p1..p9}：等级评估结果（只读注册表，不允许手工升级）；</li>
 *   <li>{@code capability.<name>}：能力状态；</li>
 *   <li>{@code evidence.<name>}：该能力的证据说明；</li>
 *   <li>{@code stat.<k>}：各模块统计。</li>
 * </ul>
 */
public final class KxReport {

    private KxReport() {
    }

    public static String render(KxRegistry registry, Map<String, String> stats) {
        return render(registry, stats, null);
    }

    public static String render(KxRegistry registry, Map<String, String> stats,
                                KxConfig config) {
        StringBuilder sb = new StringBuilder();
        sb.append("kx.version=").append(KxGrain.VERSION).append('\n');
        sb.append("kx.report.format=key-value").append('\n');
        if (registry == null) {
            sb.append("kx.registry=MISSING").append('\n');
        } else {
            List<KxStatus> levels = registry.evaluateAllLevels();
            for (int i = 0; i < levels.size(); i++) {
                sb.append("level.kx-p").append(i + 1).append('=')
                        .append(levels.get(i).name()).append('\n');
            }
            List<String> caps = new ArrayList<String>(registry.capabilities());
            Collections.sort(caps);
            for (String cap : caps) {
                sb.append("capability.").append(cap).append('=')
                        .append(registry.status(cap).name()).append('\n');
                sb.append("evidence.").append(cap).append('=')
                        .append(sanitize(registry.evidence(cap))).append('\n');
            }
        }
        if (config != null) {
            Properties props = config.toProperties();
            TreeSet<String> keys = new TreeSet<String>(props.stringPropertyNames());
            for (String key : keys) {
                sb.append("config.").append(key).append('=')
                        .append(sanitize(props.getProperty(key))).append('\n');
            }
        }
        if (stats != null) {
            TreeSet<String> keys = new TreeSet<String>(stats.keySet());
            for (String key : keys) {
                sb.append("stat.").append(key).append('=')
                        .append(sanitize(stats.get(key))).append('\n');
            }
        }
        return sb.toString();
    }

    /** 写出报告文件（通常是 {@code META-INF/kbox/kx/report.txt}）。 */
    public static void write(Path file, String report) throws IOException {
        if (file == null) {
            throw new IllegalArgumentException("报告路径不能为空");
        }
        Path parent = file.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.write(file, report.getBytes(Charset.forName("UTF-8")));
    }

    private static String sanitize(String text) {
        if (text == null) {
            return "-";
        }
        return text.replace('\n', ' ').replace('\r', ' ').replace('=', ':');
    }
}
