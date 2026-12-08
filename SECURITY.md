# Security Policy

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories (`Security` -> `Report a vulnerability`) rather than opening a public issue.

## Strictly Passive Design

`jpshield` is designed to be safe and lawful under Japan's Act on Prohibition of Unauthorized Computer Access (不正アクセス禁止法):
- Sends only a standard `GET` request to the specified URL (identical to a browser visit), public DNS queries (`TXT`, `MX`, `CAA`, `_dmarc`, `_mta-sts`), and a standard TLS handshake on port 443.
- Never performs authentication attempts, directory brute-forcing, admin-path enumeration, or payload fuzzing.
- Connects with `rustls` (`aws-lc-rs`) supporting hybrid Post-Quantum TLS `X25519MLKEM768` and verifies peer certificates against Mozilla root CAs (`webpki-roots`).
