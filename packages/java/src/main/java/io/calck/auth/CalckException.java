package io.calck.auth;

public class CalckException extends RuntimeException {
    private final String code;

    public CalckException(String code) {
        super(code);
        this.code = code;
    }

    public CalckException(String code, String message) {
        super(code + ": " + message);
        this.code = code;
    }

    public String getCode() {
        return code;
    }
}
