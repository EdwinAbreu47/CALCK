# Benchmark: CALCK v1 vs JWT (HS256)

Executed on `calck-benchmarks` (`cargo run --release`, 100,000 iterations).

## Performance & Size Results

| Metric | CALCK v1 | JWT (HS256) | Notes |
| :--- | :--- | :--- | :--- |
| **Token Size** | **77 bytes** | 169 bytes | CALCK is **54.4% smaller** on the wire |
| **Sign Throughput** | **619,977 ops/sec** (`1,613 ns/op`) | 860,148 ops/sec (`1,163 ns/op`) | CALCK hashes body + prev_sig + 10-line canonical payload |
| **Verify Throughput** | **539,422 ops/sec** (`1,854 ns/op`) | 1,667,973 ops/sec (`600 ns/op`) | CALCK includes sliding window replay check + full context binding |

## Security Comparison

| Feature | CALCK v1 | JWT (HS256) |
| :--- | :--- | :--- |
| **Replay Protection** | Built-in (`seq` + sliding window `window_size=5`) | None (requires external JTI store) |
| **HTTP Method & Path Binding** | Yes (`canonical_payload`) | No |
| **Request Body Integrity** | Yes (`body_sha256_hex`) | No |
| **Epoch Key Rotation** | Yes (`HKDF-SHA256`) | No |
| **Server State** | Stateful (`highest_seq`, `seen_seqs`, `K_req`) | Stateless |
