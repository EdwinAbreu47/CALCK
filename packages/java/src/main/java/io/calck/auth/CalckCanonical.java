package io.calck.auth;

import java.io.ByteArrayOutputStream;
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

    private static int hexVal(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    private static String percentDecodePlus(String input) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '+') {
                out.write(' ');
            } else if (c == '%' && i + 2 < input.length()) {
                int hi = hexVal(input.charAt(i + 1));
                int lo = hexVal(input.charAt(i + 2));
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 2;
                } else {
                    out.write('%');
                }
            } else if (c < 0x80) {
                out.write(c);
            } else {
                byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                out.write(utf8, 0, utf8.length);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    public static String canonicalizeRawQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) return "";
        String trimmed = rawQuery.startsWith("?") ? rawQuery.substring(1) : rawQuery;
        if (trimmed.isEmpty()) return "";
        List<QueryParam> pairs = new ArrayList<>();
        for (String part : trimmed.split("&", -1)) {
            if (part.isEmpty()) continue;
            int idx = part.indexOf('=');
            if (idx >= 0) {
                pairs.add(new QueryParam(
                        percentDecodePlus(part.substring(0, idx)),
                        percentDecodePlus(part.substring(idx + 1))));
            } else {
                pairs.add(new QueryParam(percentDecodePlus(part), ""));
            }
        }
        return canonicalizeQuery(pairs);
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
