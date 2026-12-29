import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";

import {
  CalckError,
  CalckSession,
  CalckToken,
  canonicalizeQuery,
  canonicalizeRawQuery,
  deriveEpochKey,
  deriveInitialKeys,
  x25519SharedSecret,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.resolve(__dirname, "../../../vectors/vectors_v1.json");
const suite = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
const vecs = Object.fromEntries(suite.vectors.map((v) => [v.id, v]));

test("CALCK v1 official vectors", () => {
  // 1. handshake_x25519
  const v1 = vecs["handshake_x25519"];
  const shared = x25519SharedSecret(
    hexToBytes(v1.client_private_hex),
    hexToBytes(v1.server_public_hex)
  );
  assert.equal(bytesToHex(shared), v1.expected_shared_secret_hex);

  // 2. hkdf_initial_keys
  const v2 = vecs["hkdf_initial_keys"];
  const { kReq, kEpoch } = deriveInitialKeys(
    hexToBytes(v2.shared_secret_hex),
    hexToBytes(v2.challenge_nonce_hex)
  );
  assert.equal(bytesToHex(kReq), v2.expected_k_req_hex);
  assert.equal(bytesToHex(kEpoch), v2.expected_k_epoch_hex);

  // 3, 4, 5. Chained requests
  const v3 = vecs["request_seq_1"];
  const client = new CalckSession(v3.session_id, kReq, kEpoch);
  const server = new CalckSession(v3.session_id, kReq, kEpoch);

  for (const vid of ["request_seq_1", "request_seq_2", "request_seq_3"]) {
    const v = vecs[vid];
    const q = v.raw_query_params
      ? canonicalizeQuery(v.raw_query_params)
      : v.sorted_query_string;
    assert.equal(q, v.sorted_query_string);
    const { token, canonicalPayload } = client.signRequest(
      v.timestamp,
      v.method,
      v.path,
      q,
      utf8ToBytes(v.body_utf8)
    );
    assert.equal(canonicalPayload, v.expected_canonical_payload);
    assert.equal(token.sig, v.expected_sig);
    assert.equal(token.toCompactString(), v.expected_token);
    server.verifyRequest(token, v.timestamp, v.method, v.path, q, utf8ToBytes(v.body_utf8));
  }

  // 6. epoch_rotation
  const v6 = vecs["epoch_rotation"];
  const nextEp = client.rotateEpoch();
  server.rotateEpoch();
  assert.equal(nextEp, v6.epoch);
  assert.equal(
    bytesToHex(deriveEpochKey(kEpoch, v6.session_id, nextEp)),
    v6.expected_k_req_next_hex
  );
  const { token: tokEp, canonicalPayload: payloadEp } = client.signRequest(
    v6.timestamp,
    v6.method,
    v6.path,
    v6.sorted_query_string,
    utf8ToBytes(v6.body_utf8)
  );
  assert.equal(payloadEp, v6.expected_canonical_payload);
  assert.equal(tokEp.toCompactString(), v6.expected_token);
  server.verifyRequest(
    tokEp,
    v6.timestamp,
    v6.method,
    v6.path,
    v6.sorted_query_string,
    utf8ToBytes(v6.body_utf8)
  );

  // 7. replay_rejected
  const v7 = vecs["replay_rejected"];
  assert.throws(
    () =>
      server.verifyRequest(
        CalckToken.parse(v7.token),
        v6.timestamp,
        v6.method,
        v6.path,
        v6.sorted_query_string,
        utf8ToBytes(v6.body_utf8)
      ),
    (err) => err instanceof CalckError && err.code === v7.expected_error_code
  );

  // 8. tampered_body_rejected
  const v8 = vecs["tampered_body_rejected"];
  const freshC = new CalckSession(v3.session_id, kReq, kEpoch);
  const freshS = new CalckSession(v3.session_id, kReq, kEpoch);
  const { token: tokT } = freshC.signRequest(
    1700000020,
    "POST",
    "/api/v1/transfer",
    "",
    utf8ToBytes(v8.signed_body_utf8)
  );
  assert.throws(
    () =>
      freshS.verifyRequest(
        tokT,
        1700000020,
        "POST",
        "/api/v1/transfer",
        "",
        utf8ToBytes(v8.tampered_body_utf8)
      ),
    (err) => err instanceof CalckError && err.code === v8.expected_error_code
  );
});

test("CalckSession toJSON / fromJSON round-trip preserves seq, epoch, and prevEpoch", () => {
  const kReq = new Uint8Array(32).fill(0x11);
  const kEpoch = new Uint8Array(32).fill(0x22);
  let client = new CalckSession("sess_persist_ts", kReq, kEpoch);
  let server = new CalckSession("sess_persist_ts", kReq, kEpoch);

  // sign -> serialize -> deserialize -> sign -> verify
  const { token: t1 } = client.signRequest(1700000001, "POST", "/api/orders", "", utf8ToBytes("{}"));
  server.verifyRequest(t1, 1700000001, "POST", "/api/orders", "", utf8ToBytes("{}"));

  const clientJson = JSON.stringify(client);
  const serverJson = JSON.stringify(server);
  client = CalckSession.fromJSON(JSON.parse(clientJson));
  server = CalckSession.fromJSON(JSON.parse(serverJson));

  const { token: t2 } = client.signRequest(1700000002, "GET", "/api/orders", "", new Uint8Array());
  assert.equal(t2.seq, 2);
  assert.equal(t2.epoch, 1);
  server.verifyRequest(t2, 1700000002, "GET", "/api/orders", "", new Uint8Array());

  // rotateEpoch -> serialize -> deserialize -> verify (both new epoch and prevEpoch in-flight)
  const { token: t3InFlight } = client.signRequest(1700000003, "GET", "/api/inflight", "", new Uint8Array());
  client.rotateEpoch();
  server.rotateEpoch();

  client = CalckSession.fromJSON(JSON.parse(JSON.stringify(client)));
  server = CalckSession.fromJSON(JSON.parse(JSON.stringify(server)));
  assert.equal(client.epoch, 2);
  assert.equal(server.epoch, 2);

  const { token: tEp2 } = client.signRequest(1700000004, "POST", "/api/next", "", utf8ToBytes("ok"));
  assert.equal(tEp2.epoch, 2);
  assert.equal(tEp2.seq, 1);
  server.verifyRequest(tEp2, 1700000004, "POST", "/api/next", "", utf8ToBytes("ok"));
  server.verifyRequest(t3InFlight, 1700000003, "GET", "/api/inflight", "", new Uint8Array());
});

test("canonicalizeRawQuery matches shared raw_query_vectors", () => {
  const vectorsPath = path.resolve(import.meta.dirname, "../../../vectors/vectors_v1.json");
  const data = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
  for (const v of data.raw_query_vectors) {
    assert.equal(canonicalizeRawQuery(v.raw_query), v.expected_canonical_query, v.id);
  }
});

test("default windowSize=64 handles 25 concurrent out-of-order requests", () => {
  const kReq = new Uint8Array(32).fill(0x11);
  const kEpoch = new Uint8Array(32).fill(0x22);
  const client = new CalckSession("sess_burst_ts", kReq, kEpoch);
  const server = new CalckSession("sess_burst_ts", kReq, kEpoch);
  assert.equal(server.windowSize, 64);

  const reqs = [];
  for (let i = 0; i < 25; i++) {
    const { token, canonicalPayload } = client.signRequest(1700000000 + i, "GET", "/api/burst", "", new Uint8Array());
    const prevHash = canonicalPayload.split("\n")[9];
    reqs.push({ i, token, prevHash });
  }

  for (const r of reqs.reverse()) {
    server.verifyRequest(r.token, 1700000000 + r.i, "GET", "/api/burst", "", new Uint8Array(), r.prevHash);
  }
});
