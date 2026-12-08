# Changelog

## [0.1.0] - 2026-12-09

### Added
- Initial release of `jpshield`, a strictly passive Japanese web perimeter, 3rd-party supply-chain, and Post-Quantum TLS (`X25519MLKEM768`) auditor.
- 40+ Japanese & global 3rd-party web JS/iframe/inline-loader vendor signatures (PAY.JP, GMO-PG, SB Payment, KOMOJU, Plaid KARTE, LINE Tag, Yahoo! JAPAN YTM/YAds, ChatPlus, Channel.io, SATORI, b->dash, public CDNs) with SRI and CSP checks.
- 23+ Japanese & global email/marketing contractor signatures mapped from public `MX` and `SPF` records (Arara/repica, Cuenote, Blastmail, Customers Mail Cloud, SendGrid, Amazon SES, Google Workspace, Microsoft 365, Sakura Internet, Xserver, GMO, Cybozu, freee, Salesforce, HubSpot, Zendesk) plus DMARC, CAA, and MTA-STS checks.
- Native `rustls` (`aws-lc-rs`) TLS 1.3 + hybrid Post-Quantum `X25519MLKEM768` detector and X.509 certificate expiry check.
- Passive Japanese stack fingerprinting (EC-CUBE, WordPress + Welcart, Movable Type, baserCMS, Cybozu/kintone, STUDIO, Shopify, BASE, MakeShop, ColorMe, futureshop) and security header / cookie hygiene checks.
- Bilingual Text (`--lang ja` / `--lang en`), JSON, and Markdown outputs with CI `--fail-below` gate, `llms.txt`, and Agent Skill (`skills/jpshield/SKILL.md`).
