package com.kbox.kx.crypto;

/**
 * KX 密码学异常。对外只暴露稳定的错误码（AUTH_FAILED / REPLAY_REJECTED /
 * UNSUPPORTED），不携带明文、密钥、nonce 等敏感信息，避免错误信息泄漏。
 */
public final class KxCryptoException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public static final String AUTH_FAILED = "AUTH_FAILED";
    public static final String REPLAY_REJECTED = "REPLAY_REJECTED";
    public static final String UNSUPPORTED = "UNSUPPORTED";

    private final String code;

    public KxCryptoException(String code) {
        this(code, code);
    }

    public KxCryptoException(String code, String detail) {
        super(code + detailSuffix(detail));
        this.code = code;
    }

    public KxCryptoException(String code, String detail, Throwable cause) {
        super(code + detailSuffix(detail), cause);
        this.code = code;
    }

    public String getCode() {
        return code;
    }

    private static String detailSuffix(String detail) {
        if (detail == null || detail.isEmpty()) {
            return "";
        }
        return ": " + detail;
    }
}
