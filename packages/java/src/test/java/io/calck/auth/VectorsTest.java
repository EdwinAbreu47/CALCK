package io.calck.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class VectorsTest {
    private static byte[] hexToBytes(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    private static String bytesToHex(byte[] bytes) {
        return HexFormat.of().formatHex(bytes);
    }

    @Test
    void allV1VectorsPass() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode root = mapper.readTree(Path.of("../../vectors/vectors_v1.json").toFile());
        Map<String, JsonNode> vecs = new HashMap<>();
        for (JsonNode v : root.get("vectors")) {
            vecs.put(v.get("id").asText(), v);
        }

        // 1. handshake_x25519
        JsonNode v1 = vecs.get("handshake_x25519");
        byte[] shared = CalckCrypto.x25519SharedSecret(
                hexToBytes(v1.get("client_private_hex").asText()),
                hexToBytes(v1.get("server_public_hex").asText()));
        assertEquals(v1.get("expected_shared_secret_hex").asText(), bytesToHex(shared));

        // 2. hkdf_initial_keys
        JsonNode v2 = vecs.get("hkdf_initial_keys");
        var keys = CalckCrypto.deriveInitialKeys(
                hexToBytes(v2.get("shared_secret_hex").asText()),
                hexToBytes(v2.get("challenge_nonce_hex").asText()));
        assertEquals(v2.get("expected_k_req_hex").asText(), bytesToHex(keys.kReq()));
        assertEquals(v2.get("expected_k_epoch_hex").asText(), bytesToHex(keys.kEpoch()));

        // 3, 4, 5. Chained requests
        JsonNode v3 = vecs.get("request_seq_1");
        String sessionId = v3.get("session_id").asText();
        CalckSession client = new CalckSession(sessionId, keys.kReq(), keys.kEpoch());
        CalckSession server = new CalckSession(sessionId, keys.kReq(), keys.kEpoch());

        for (String vid : List.of("request_seq_1", "request_seq_2", "request_seq_3")) {
            JsonNode v = vecs.get(vid);
            String q;
            if (v.has("raw_query_params")) {
                List<CalckCanonical.QueryParam> params = new ArrayList<>();
                for (JsonNode p : v.get("raw_query_params")) {
                    params.add(new CalckCanonical.QueryParam(p.get(0).asText(), p.get(1).asText()));
                }
                q = CalckCanonical.canonicalizeQuery(params);
            } else {
                q = v.get("sorted_query_string").asText();
            }
            assertEquals(v.get("sorted_query_string").asText(), q);
            var signed = client.signRequest(
                    v.get("timestamp").asLong(), v.get("method").asText(), v.get("path").asText(),
                    q, v.get("body_utf8").asText().getBytes(StandardCharsets.UTF_8));
            assertEquals(v.get("expected_canonical_payload").asText(), signed.canonicalPayload());
            assertEquals(v.get("expected_sig").asText(), signed.token().sig());
            assertEquals(v.get("expected_token").asText(), signed.token().toCompactString());
            server.verifyRequest(signed.token(), v.get("timestamp").asLong(), v.get("method").asText(),
                    v.get("path").asText(), q, v.get("body_utf8").asText().getBytes(StandardCharsets.UTF_8));
        }

        // 6. epoch_rotation
        JsonNode v6 = vecs.get("epoch_rotation");
        long nextEp = client.rotateEpoch();
        server.rotateEpoch();
        assertEquals(v6.get("epoch").asLong(), nextEp);
        assertEquals(v6.get("expected_k_req_next_hex").asText(),
                bytesToHex(CalckCrypto.deriveEpochKey(keys.kEpoch(), sessionId, nextEp)));
        var signedEp = client.signRequest(
                v6.get("timestamp").asLong(), v6.get("method").asText(), v6.get("path").asText(),
                v6.get("sorted_query_string").asText(), v6.get("body_utf8").asText().getBytes(StandardCharsets.UTF_8));
        assertEquals(v6.get("expected_canonical_payload").asText(), signedEp.canonicalPayload());
        assertEquals(v6.get("expected_token").asText(), signedEp.token().toCompactString());
        server.verifyRequest(signedEp.token(), v6.get("timestamp").asLong(), v6.get("method").asText(),
                v6.get("path").asText(), v6.get("sorted_query_string").asText(),
                v6.get("body_utf8").asText().getBytes(StandardCharsets.UTF_8));

        // 7. replay_rejected
        JsonNode v7 = vecs.get("replay_rejected");
        CalckException replayEx = assertThrows(CalckException.class, () ->
                server.verifyRequest(CalckToken.parse(v7.get("token").asText()),
                        v6.get("timestamp").asLong(), v6.get("method").asText(), v6.get("path").asText(),
                        v6.get("sorted_query_string").asText(),
                        v6.get("body_utf8").asText().getBytes(StandardCharsets.UTF_8)));
        assertEquals(v7.get("expected_error_code").asText(), replayEx.getCode());

        // 8. tampered_body_rejected
        JsonNode v8 = vecs.get("tampered_body_rejected");
        CalckSession freshC = new CalckSession(sessionId, keys.kReq(), keys.kEpoch());
        CalckSession freshS = new CalckSession(sessionId, keys.kReq(), keys.kEpoch());
        var tokT = freshC.signRequest(1700000020L, "POST", "/api/v1/transfer", "",
                v8.get("signed_body_utf8").asText().getBytes(StandardCharsets.UTF_8));
        CalckException tamperEx = assertThrows(CalckException.class, () ->
                freshS.verifyRequest(tokT.token(), 1700000020L, "POST", "/api/v1/transfer", "",
                        v8.get("tampered_body_utf8").asText().getBytes(StandardCharsets.UTF_8)));
        assertEquals(v8.get("expected_error_code").asText(), tamperEx.getCode());
    }

    @Test
    void testSessionExportAndRestoreState() {
        byte[] kReq = new byte[32];
        byte[] kEpoch = new byte[32];
        java.util.Arrays.fill(kReq, (byte) 0x11);
        java.util.Arrays.fill(kEpoch, (byte) 0x22);

        CalckSession client = new CalckSession("sess_java_ser", kReq, kEpoch);
        CalckSession server = new CalckSession("sess_java_ser", kReq, kEpoch);

        var t1 = client.signRequest(1700000001L, "POST", "/api/pay", "", "{}".getBytes(StandardCharsets.UTF_8));
        server.verifyRequest(t1.token(), 1700000001L, "POST", "/api/pay", "", "{}".getBytes(StandardCharsets.UTF_8));

        client = CalckSession.fromState(client.exportState());
        server = CalckSession.fromState(server.exportState());

        var t2 = client.signRequest(1700000002L, "GET", "/api/pay", "", new byte[0]);
        assertEquals(2L, t2.token().seq());
        server.verifyRequest(t2.token(), 1700000002L, "GET", "/api/pay", "", new byte[0]);

        var t3InFlight = client.signRequest(1700000003L, "GET", "/api/inflight", "", new byte[0]);
        client.rotateEpoch();
        server.rotateEpoch();

        client = CalckSession.fromState(client.exportState());
        server = CalckSession.fromState(server.exportState());

        var tEp2 = client.signRequest(1700000004L, "POST", "/api/next", "", "ok".getBytes(StandardCharsets.UTF_8));
        assertEquals(2L, tEp2.token().epoch());
        assertEquals(1L, tEp2.token().seq());
        server.verifyRequest(tEp2.token(), 1700000004L, "POST", "/api/next", "", "ok".getBytes(StandardCharsets.UTF_8));
        server.verifyRequest(t3InFlight.token(), 1700000003L, "GET", "/api/inflight", "", new byte[0]);
    }

    @Test
    void testCanonicalizeRawQueryMatchesSharedVectors() throws Exception {
        Path vectorsPath = Path.of("..", "..", "vectors", "vectors_v1.json");
        JsonNode root = new ObjectMapper().readTree(Files.readString(vectorsPath));
        for (JsonNode v : root.get("raw_query_vectors")) {
            assertEquals(
                    v.get("expected_canonical_query").asText(),
                    CalckCanonical.canonicalizeRawQuery(v.get("raw_query").asText()),
                    v.get("id").asText());
        }
    }

    @Test
    void testDefaultWindow64Handles25OutOfOrderRequests() {
        byte[] kReq = new byte[32];
        byte[] kEpoch = new byte[32];
        java.util.Arrays.fill(kReq, (byte) 0x11);
        java.util.Arrays.fill(kEpoch, (byte) 0x22);

        CalckSession client = new CalckSession("sess_java_burst", kReq, kEpoch);
        CalckSession server = new CalckSession("sess_java_burst", kReq, kEpoch);

        record Req(long idx, CalckToken token, String prevHash) {}
        java.util.List<Req> reqs = new java.util.ArrayList<>();
        for (long i = 0; i < 25; i++) {
            var signed = client.signRequest(1700000000L + i, "GET", "/api/burst", "", new byte[0]);
            String prevHash = signed.canonicalPayload().split("\n")[9];
            reqs.add(new Req(i, signed.token(), prevHash));
        }

        java.util.Collections.reverse(reqs);
        for (Req r : reqs) {
            server.verifyRequest(r.token(), 1700000000L + r.idx(), "GET", "/api/burst", "", new byte[0], r.prevHash());
        }
    }
}
