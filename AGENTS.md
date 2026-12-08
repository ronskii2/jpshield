# jpshield — rules for contributors and coding agents

## Engineering Axioms

1. **Strictly passive only.** Never add admin-URL probing, directory brute-forcing, vulnerability exploitation, or port scanning. `jpshield` only performs normal `GET /`, public DNS lookups (`TXT`/`MX`/`CAA`/`_dmarc`/`_mta-sts`), and a standard TLS handshake.
2. **Native Post-Quantum TLS (`X25519MLKEM768`).** TLS probing must use `rustls` + `aws-lc-rs` with `X25519MLKEM768` prioritized first — never shell out to legacy host OpenSSL.
3. **No unverified vendor signatures.** Every Japanese web or email vendor added to `src/vendors.rs` must use real, documented production hostnames/SPF includes and include an offline regression test in `tests/audit_offline.rs`.
4. **Transparent, honest scoring.** Every score deduction must map to an explicit finding with concrete Japanese and English remediation guidance.

## Verification Gate

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```
