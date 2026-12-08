package io.calck.auth;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

public final class CalckCanonical {
    private CalckCanonical() {}

    public record QueryParam(String key, String value) {}

    public static String rfc3986Encode(String input) {
        byte[] bytes = input.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(bytes.length);
        for (byte b : bytes) {
            int c = b & 0xFF;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '.' || c == '_' || c == '~') {
                sb.append((char) c);
            } else {
                sb.append(String.format("%%%02X", c));
            }
        }
        return sb.toString();
    }

    public static String canonicalizeQuery(List<QueryParam> params) {
        if (params == null || params.isEmpty()) return "";
        List<QueryParam> encoded = new ArrayList<>(params.size());
        for (QueryParam p : params) {
            encoded.add(new QueryParam(rfc3986Encode(p.key()), rfc3986Encode(p.value())));
        }
        encoded.sort(Comparator.comparing(QueryParam::key).thenComparing(QueryParam::value));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < encoded.size(); i++) {
            if (i > 0) sb.append('&');
            sb.append(encoded.get(i).key()).append('=').append(encoded.get(i).value());
        }
        return sb.toString();
    }

    public static String computePrevSigHash(String sessionId, long seq, String prevSig) {
        if (seq == 1) {
            return CalckCrypto.sha256Hex(sessionId.getBytes(StandardCharsets.UTF_8));
        }
        return CalckCrypto.sha256Hex((prevSig == null ? "" : prevSig).getBytes(StandardCharsets.UTF_8));
    }

    public static String buildCanonicalPayload(
            String sessionId, long epoch, long seq, long timestampUtcUnix,
            String method, String path, String sortedQueryString,
            String bodySha256Hex, String prevSigSha256Hex) {
        String canonicalPath = (path == null || path.isEmpty()) ? "/" : path;
        return String.join("\n",
                "calck-v1",
                sessionId,
                Long.toString(epoch),
                Long.toString(seq),
                Long.toString(timestampUtcUnix),
                method.toUpperCase(),
                canonicalPath,
                sortedQueryString,
                bodySha256Hex,
                prevSigSha256Hex
        );
    }
}
