# Contributing to jpshield

Contributions of Japanese web/email vendor signatures, passive stack fingerprints, and parser improvements are very welcome.

## Rules

1. Keep all checks **strictly passive** (only standard `GET /`, public DNS, and TLS handshake).
2. Add offline tests in `tests/audit_offline.rs` for every new vendor signature or rule.
3. Run the verification gate before opening a PR:
   ```sh
   cargo fmt --all -- --check
   cargo clippy --all-targets -- -D warnings
   cargo test --all-targets
   ```
