package com.kbox.kx.authz;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * KX 授权引擎：五类行为 + 授权上下文绑定 + 查询限流 + 统一错误 + 域边界 + 访问日志。
 *
 * <p>设计目标之一是<b>不泄漏资源是否存在</b>：未知资源与“无权限”返回同一个
 * 错误码 AUTH_DENIED，详细原因只写入本地访问日志，不进入对外错误。</p>
 */
public final class KxAuthzEngine {

    /** 五类受保护行为。 */
    public enum Behavior {
        PUBLIC_INTERFACE,
        AUTHORIZED_FUNCTION,
        RESTRICTED_FUNCTION,
        DENIED_OPERATION,
        INTERNAL_SECRET_STATE
    }

    /** 统一错误码（对外只暴露这四类，避免信息泄漏）。 */
    public enum ErrorCode {
        AUTH_DENIED,
        RESOURCE_EXHAUSTED,
        INTERNAL_ERROR,
        PROTOCOL_ERROR
    }

    /** 授权上下文：调用方身份 + 域 + 时间窗口。 */
    public static final class AuthContext {
        private final String caller;
        private final String domain;
        private final long validFrom;
        private final long validUntil;

        public AuthContext(String caller, String domain, long validFrom,
                           long validUntil) {
            this.caller = caller;
            this.domain = domain;
            this.validFrom = validFrom;
            this.validUntil = validUntil;
        }

        public String getCaller() {
            return caller;
        }

        public String getDomain() {
            return domain;
        }

        public long getValidFrom() {
            return validFrom;
        }

        public long getValidUntil() {
            return validUntil;
        }

        @Override
        public String toString() {
            return "ctx(" + caller + "@" + domain + " [" + validFrom + ","
                    + validUntil + "])";
        }
    }

    /** 决策结果。 */
    public static final class Result {
        private final boolean allowed;
        private final ErrorCode errorCode;
        private final String publicMessage;

        private Result(boolean allowed, ErrorCode errorCode, String publicMessage) {
            this.allowed = allowed;
            this.errorCode = errorCode;
            this.publicMessage = publicMessage;
        }

        static Result allow() {
            return new Result(true, null, "ok");
        }

        static Result deny(ErrorCode code) {
            switch (code) {
                case RESOURCE_EXHAUSTED:
                    return new Result(false, code, "resource exhausted");
                case INTERNAL_ERROR:
                    return new Result(false, code, "internal error");
                case PROTOCOL_ERROR:
                    return new Result(false, code, "protocol error");
                case AUTH_DENIED:
                default:
                    return new Result(false, ErrorCode.AUTH_DENIED, "denied");
            }
        }

        public boolean isAllowed() {
            return allowed;
        }

        public ErrorCode getErrorCode() {
            return errorCode;
        }

        public String getPublicMessage() {
            return publicMessage;
        }

        @Override
        public String toString() {
            return allowed ? "ALLOW" : ("DENY/" + errorCode);
        }
    }

    /** 访问日志（仅本地可见）。 */
    public static final class LogEntry {
        private final long time;
        private final String caller;
        private final String domain;
        private final String resource;
        private final Behavior behavior;
        private final boolean allowed;
        private final ErrorCode errorCode;
        private final String detail;

        LogEntry(long time, String caller, String domain, String resource,
                 Behavior behavior, boolean allowed, ErrorCode errorCode,
                 String detail) {
            this.time = time;
            this.caller = caller;
            this.domain = domain;
            this.resource = resource;
            this.behavior = behavior;
            this.allowed = allowed;
            this.errorCode = errorCode;
            this.detail = detail;
        }

        public long getTime() {
            return time;
        }

        public String getCaller() {
            return caller;
        }

        public String getDomain() {
            return domain;
        }

        public String getResource() {
            return resource;
        }

        public Behavior getBehavior() {
            return behavior;
        }

        public boolean isAllowed() {
            return allowed;
        }

        public ErrorCode getErrorCode() {
            return errorCode;
        }

        public String getDetail() {
            return detail;
        }

        @Override
        public String toString() {
            return time + " " + caller + "@" + domain + " " + resource + " "
                    + (behavior == null ? "-" : behavior) + " -> "
                    + (allowed ? "ALLOW" : ("DENY/" + errorCode)) + " (" + detail + ")";
        }
    }

    /** 资源策略。 */
    private static final class Policy {
        private final String resource;
        private final Behavior behavior;
        private final String domain;
        private final Set<String> allowedCallers;

        Policy(String resource, Behavior behavior, String domain,
               Set<String> allowedCallers) {
            this.resource = resource;
            this.behavior = behavior;
            this.domain = domain;
            this.allowedCallers = Collections.unmodifiableSet(
                    new LinkedHashSet<String>(allowedCallers));
        }
    }

    private static final int LOG_CAPACITY = 512;
    private static final String INTERNAL_CALLER = "kx.internal";
    private static final String INTERNAL_DOMAIN = "kx.core";

    private final Map<String, Policy> policies = new LinkedHashMap<String, Policy>();
    private final Map<String, Deque<Long>> callerWindows =
            new LinkedHashMap<String, Deque<Long>>();
    private final List<LogEntry> log = new ArrayList<LogEntry>();

    private final long queryWindowMillis;
    private final int maxQueriesPerWindow;
    private final int maxTotalQueries;
    private int totalQueries;

    public KxAuthzEngine(int maxQueriesPerWindow, long queryWindowMillis,
                         int maxTotalQueries) {
        if (maxQueriesPerWindow < 1 || maxTotalQueries < 1) {
            throw new IllegalArgumentException("查询上限必须 >= 1");
        }
        if (queryWindowMillis < 1) {
            throw new IllegalArgumentException("时间窗口必须为正");
        }
        this.maxQueriesPerWindow = maxQueriesPerWindow;
        this.queryWindowMillis = queryWindowMillis;
        this.maxTotalQueries = maxTotalQueries;
    }

    /** 默认：每调用方 10 次/分钟，总计 1000 次。 */
    public KxAuthzEngine() {
        this(10, 60L * 1000L, 1000);
    }

    public synchronized void declare(String resource, Behavior behavior,
                                     String domain, Set<String> allowedCallers) {
        if (resource == null || resource.trim().isEmpty()) {
            throw new IllegalArgumentException("资源名不能为空");
        }
        if (behavior == null || domain == null || domain.trim().isEmpty()) {
            throw new IllegalArgumentException("行为/域不能为空: " + resource);
        }
        Set<String> callers = allowedCallers == null
                ? new LinkedHashSet<String>() : allowedCallers;
        policies.put(resource, new Policy(resource, behavior, domain, callers));
    }

    public synchronized void declarePublic(String resource, String domain) {
        declare(resource, Behavior.PUBLIC_INTERFACE, domain,
                Collections.<String>emptySet());
    }

    /**
     * 授权查询。所有失败统一为用户可见的四类错误码；具体原因只在本地日志中。
     */
    public synchronized Result authorize(AuthContext ctx, String resource, long now) {
        try {
            return decide(ctx, resource, now);
        } catch (RuntimeException e) {
            appendLog(now, ctx, resource, null, false, ErrorCode.INTERNAL_ERROR,
                    "内部异常: " + e.getClass().getSimpleName());
            return Result.deny(ErrorCode.INTERNAL_ERROR);
        }
    }

    private Result decide(AuthContext ctx, String resource, long now) {
        if (ctx == null) {
            appendLog(now, null, resource, null, false, ErrorCode.PROTOCOL_ERROR,
                    "缺少授权上下文");
            return Result.deny(ErrorCode.PROTOCOL_ERROR);
        }
        String caller = ctx.getCaller();
        String domain = ctx.getDomain();
        if (caller == null || caller.trim().isEmpty()
                || domain == null || domain.trim().isEmpty()
                || ctx.getValidUntil() < ctx.getValidFrom()) {
            appendLog(now, ctx, resource, null, false, ErrorCode.PROTOCOL_ERROR,
                    "上下文畸形");
            return Result.deny(ErrorCode.PROTOCOL_ERROR);
        }
        if (now < ctx.getValidFrom() || now > ctx.getValidUntil()) {
            appendLog(now, ctx, resource, null, false, ErrorCode.AUTH_DENIED,
                    "上下文不在有效时间窗口内");
            return Result.deny(ErrorCode.AUTH_DENIED);
        }

        Policy policy = policies.get(resource);
        if (policy == null) {
            // 未知资源与无权限同码，避免探测资源存在性
            appendLog(now, ctx, resource, null, false, ErrorCode.AUTH_DENIED,
                    "未知资源");
            return Result.deny(ErrorCode.AUTH_DENIED);
        }
        if (!policy.domain.equals(domain)) {
            appendLog(now, ctx, resource, policy.behavior, false, ErrorCode.AUTH_DENIED,
                    "域边界违规: 期望 " + policy.domain + " 实际 " + domain);
            return Result.deny(ErrorCode.AUTH_DENIED);
        }

        switch (policy.behavior) {
            case DENIED_OPERATION:
                appendLog(now, ctx, resource, policy.behavior, false,
                        ErrorCode.AUTH_DENIED, "DENIED_OPERATION 直接拒绝");
                return Result.deny(ErrorCode.AUTH_DENIED);
            case INTERNAL_SECRET_STATE:
                if (!INTERNAL_CALLER.equals(caller)
                        || !INTERNAL_DOMAIN.equals(domain)) {
                    appendLog(now, ctx, resource, policy.behavior, false,
                            ErrorCode.AUTH_DENIED, "内部状态对外不可见");
                    return Result.deny(ErrorCode.AUTH_DENIED);
                }
                break;
            case PUBLIC_INTERFACE:
                break;
            case AUTHORIZED_FUNCTION:
            case RESTRICTED_FUNCTION:
            default:
                if (!policy.allowedCallers.contains(caller)) {
                    appendLog(now, ctx, resource, policy.behavior, false,
                            ErrorCode.AUTH_DENIED, "调用方未被授权");
                    return Result.deny(ErrorCode.AUTH_DENIED);
                }
                if (policy.behavior == Behavior.RESTRICTED_FUNCTION) {
                    // 受限函数要求调用方与资源同域，且必须显式声明（空集合即拒绝）
                    if (policy.allowedCallers.isEmpty()) {
                        appendLog(now, ctx, resource, policy.behavior, false,
                                ErrorCode.AUTH_DENIED, "受限函数缺少显式授权集合");
                        return Result.deny(ErrorCode.AUTH_DENIED);
                    }
                }
                break;
        }

        Result quota = consumeQuota(caller, now);
        if (!quota.isAllowed()) {
            appendLog(now, ctx, resource, policy.behavior, false,
                    quota.getErrorCode(), "查询限流");
            return quota;
        }
        appendLog(now, ctx, resource, policy.behavior, true, null, "ok");
        return Result.allow();
    }

    private Result consumeQuota(String caller, long now) {
        if (totalQueries >= maxTotalQueries) {
            return Result.deny(ErrorCode.RESOURCE_EXHAUSTED);
        }
        Deque<Long> window = callerWindows.get(caller);
        if (window == null) {
            window = new ArrayDeque<Long>();
            callerWindows.put(caller, window);
        }
        while (!window.isEmpty() && now - window.peekFirst().longValue()
                > queryWindowMillis) {
            window.pollFirst();
        }
        if (window.size() >= maxQueriesPerWindow) {
            return Result.deny(ErrorCode.RESOURCE_EXHAUSTED);
        }
        window.addLast(Long.valueOf(now));
        totalQueries++;
        return Result.allow();
    }

    private void appendLog(long now, AuthContext ctx, String resource,
                           Behavior behavior, boolean allowed,
                           ErrorCode error, String detail) {
        String caller = ctx == null ? "-" : ctx.getCaller();
        String domain = ctx == null ? "-" : ctx.getDomain();
        log.add(new LogEntry(now, caller, domain, resource == null ? "-" : resource,
                behavior, allowed, error, detail));
        while (log.size() > LOG_CAPACITY) {
            log.remove(0);
        }
    }

    public synchronized List<LogEntry> accessLog() {
        return Collections.unmodifiableList(new ArrayList<LogEntry>(log));
    }

    public synchronized int queryCount() {
        return totalQueries;
    }

    public synchronized Set<String> declaredResources() {
        return new LinkedHashSet<String>(policies.keySet());
    }
}
