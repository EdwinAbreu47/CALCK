package io.calck.auth;

public record CalckToken(String sessionId, long epoch, long seq, String sig) {
    public String toCompactString() {
        return "CALCK1." + sessionId + "." + epoch + "." + seq + "." + sig;
    }

    public static CalckToken parse(String raw) {
        String[] parts = raw.trim().split("\\.");
        if (parts.length != 5 || !"CALCK1".equals(parts[0])) {
            throw new CalckException("INVALID_TOKEN_FORMAT", "expected CALCK1.<session_id>.<epoch>.<seq>.<sig>");
        }
        if (parts[1].isEmpty() || parts[4].isEmpty()) {
            throw new CalckException("INVALID_TOKEN_FORMAT", "empty session_id or sig");
        }
        try {
            long epoch = Long.parseLong(parts[2]);
            long seq = Long.parseLong(parts[3]);
            return new CalckToken(parts[1], epoch, seq, parts[4]);
        } catch (NumberFormatException e) {
            throw new CalckException("INVALID_TOKEN_FORMAT", "invalid epoch or seq");
        }
    }
}
