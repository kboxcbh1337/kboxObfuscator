package com.kbox.kx.leakage;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 受限泄漏模型：{@code Leakage(x) = PublicMetadata + AuthorizedOutput +
 * ExplicitError + DeclaredSideChannels}。
 *
 * <p>强制规则：<b>未测量的项必须显式标记 UNMEASURED，绝不允许记为 0</b>。
 * 因此每条记录都必须带分类、通道归属和测量状态；默认模型为 9 个类别各
 * 建立一条 UNMEASURED 记录，避免“默认即零泄漏”的假结论。</p>
 */
public final class KxLeakageModel {

    public enum Category {
        INPUT,
        OUTPUT,
        ERROR,
        EXECUTION_TIME,
        RESOURCE,
        NETWORK,
        CACHE,
        AUTHORIZATION,
        TRACE
    }

    /** 泄漏归属通道。 */
    public enum Channel {
        PUBLIC_METADATA,
        AUTHORIZED_OUTPUT,
        EXPLICIT_ERROR,
        DECLARED_SIDE_CHANNEL
    }

    public enum Measurement {
        MEASURED,
        UNMEASURED
    }

    /** 单条泄漏记录（不可变）。 */
    public static final class Entry {
        private final Category category;
        private final String item;
        private final Channel channel;
        private final Measurement measurement;
        private final String observation;
        private final String note;

        Entry(Category category, String item, Channel channel,
              Measurement measurement, String observation, String note) {
            this.category = category;
            this.item = item;
            this.channel = channel;
            this.measurement = measurement;
            this.observation = observation;
            this.note = note;
        }

        public Category getCategory() {
            return category;
        }

        public String getItem() {
            return item;
        }

        public Channel getChannel() {
            return channel;
        }

        public Measurement getMeasurement() {
            return measurement;
        }

        public String getObservation() {
            return observation;
        }

        public String getNote() {
            return note;
        }

        @Override
        public String toString() {
            return category + "." + item + "=" + measurement
                    + (observation == null ? "" : "(" + observation + ")");
        }
    }

    private static final String FORMULA =
            "Leakage(x)=PublicMetadata+AuthorizedOutput+ExplicitError+DeclaredSideChannels";

    private final Map<String, Entry> entries = new LinkedHashMap<String, Entry>();

    public KxLeakageModel() {
        markUnmeasured(Category.INPUT, "编译期输入字节码",
                Channel.PUBLIC_METADATA, "输入本身即公开，但不是“零泄漏”的测量结果");
        markUnmeasured(Category.OUTPUT, "受保护表示字节",
                Channel.AUTHORIZED_OUTPUT, "grain.bin 的可观察字节未做统计测量");
        markUnmeasured(Category.ERROR, "显式错误信息",
                Channel.EXPLICIT_ERROR, "统一错误码已定义，但未测量各码的出现频率");
        markUnmeasured(Category.EXECUTION_TIME, "IR 翻译/校验耗时",
                Channel.DECLARED_SIDE_CHANNEL, "未在目标机器上采样，不能记作 0");
        markUnmeasured(Category.RESOURCE, "内存/句柄占用",
                Channel.DECLARED_SIDE_CHANNEL, "无资源计量数据");
        markUnmeasured(Category.NETWORK, "网络访问",
                Channel.DECLARED_SIDE_CHANNEL, "KX 当前无网络路径，但仍未测量");
        markUnmeasured(Category.CACHE, "grain 缓存命中",
                Channel.DECLARED_SIDE_CHANNEL, "缓存实现未纳入本轮，未测量");
        markUnmeasured(Category.AUTHORIZATION, "授权决策结果",
                Channel.AUTHORIZED_OUTPUT, "仅定义了统一错误码，未统计分布");
        markUnmeasured(Category.TRACE, "运行轨迹/指令序列",
                Channel.DECLARED_SIDE_CHANNEL, "未采集轨迹，禁止假设为零");
    }

    public static String formula() {
        return FORMULA;
    }

    /** 声明一个数据项（已存在则保留原测量状态）。 */
    public synchronized void declare(Category category, String item,
                                     Channel channel, String note) {
        requireKey(category, item, channel);
        String key = key(category, item);
        if (!entries.containsKey(key)) {
            entries.put(key, new Entry(category, item, channel,
                    Measurement.UNMEASURED, null,
                    note == null ? "未测量" : note));
        }
    }

    /** 记录一次真实测量。观测值必须非空，否则拒绝（防止把“没测”写成 0）。 */
    public synchronized void measure(Category category, String item,
                                     Channel channel, String observation) {
        requireKey(category, item, channel);
        if (observation == null || observation.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "观测值不能为空；未测量项必须使用 markUnmeasured");
        }
        entries.put(key(category, item), new Entry(category, item, channel,
                Measurement.MEASURED, observation, "已测量"));
    }

    /** 标记为未测量（附带原因）。 */
    public synchronized void markUnmeasured(Category category, String item,
                                            Channel channel, String reason) {
        requireKey(category, item, channel);
        entries.put(key(category, item), new Entry(category, item, channel,
                Measurement.UNMEASURED, null,
                reason == null || reason.trim().isEmpty() ? "未测量" : reason));
    }

    public synchronized List<Entry> entries() {
        return Collections.unmodifiableList(new ArrayList<Entry>(entries.values()));
    }

    public synchronized List<Entry> forCategory(Category category) {
        List<Entry> out = new ArrayList<Entry>();
        for (Entry e : entries.values()) {
            if (e.getCategory() == category) {
                out.add(e);
            }
        }
        return out;
    }

    public synchronized boolean isMeasured(Category category, String item) {
        Entry e = entries.get(key(category, item));
        return e != null && e.getMeasurement() == Measurement.MEASURED;
    }

    public synchronized int unmeasuredCount() {
        int n = 0;
        for (Entry e : entries.values()) {
            if (e.getMeasurement() == Measurement.UNMEASURED) {
                n++;
            }
        }
        return n;
    }

    public synchronized int measuredCount() {
        int n = 0;
        for (Entry e : entries.values()) {
            if (e.getMeasurement() == Measurement.MEASURED) {
                n++;
            }
        }
        return n;
    }

    /** 每个类别至少一条记录（报告前置条件）。 */
    public synchronized List<Category> missingCategories() {
        List<Category> missing = new ArrayList<Category>();
        for (Category c : Category.values()) {
            if (forCategory(c).isEmpty()) {
                missing.add(c);
            }
        }
        return missing;
    }

    /** key=value 报告。 */
    public synchronized String report() {
        StringBuilder sb = new StringBuilder();
        sb.append("leakage.formula=").append(FORMULA).append('\n');
        sb.append("leakage.entries=").append(entries.size()).append('\n');
        sb.append("leakage.measured=").append(measuredCount()).append('\n');
        sb.append("leakage.unmeasured=").append(unmeasuredCount()).append('\n');
        for (Entry e : entries.values()) {
            String value = e.getMeasurement() == Measurement.MEASURED
                    ? e.getObservation()
                    : "UNMEASURED";
            sb.append("leakage.").append(e.getCategory().name().toLowerCase())
                    .append('.').append(e.getItem())
                    .append('=').append(value)
                    .append(" channel=").append(e.getChannel().name())
                    .append(" note=").append(sanitize(e.getNote()))
                    .append('\n');
        }
        return sb.toString();
    }

    private static void requireKey(Category category, String item, Channel channel) {
        if (category == null) {
            throw new IllegalArgumentException("泄漏类别不能为空");
        }
        if (item == null || item.trim().isEmpty()) {
            throw new IllegalArgumentException("泄漏项名称不能为空");
        }
        if (channel == null) {
            throw new IllegalArgumentException("泄漏通道不能为空");
        }
    }

    private static String key(Category category, String item) {
        return category.name() + "/" + item;
    }

    private static String sanitize(String text) {
        if (text == null) {
            return "-";
        }
        return text.replace('\n', ' ').replace('\r', ' ').replace('=', ':');
    }
}
