# jpshield

[![CI](https://github.com/ronskii2/jpshield/actions/workflows/ci.yml/badge.svg)](https://github.com/ronskii2/jpshield/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ronskii2/jpshield)](https://github.com/ronskii2/jpshield/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](Cargo.toml)

> **[日本語版 README はこちら (README.ja.md)](./README.ja.md)**

**jpshield** is a strictly passive 5-second security auditor for Japanese websites and SaaS estates. From a single normal `GET /`, public DNS lookups (`TXT`/`MX`/`CAA`/`_dmarc`/`_mta-sts`), and a native `rustls` (`aws-lc-rs`) TLS handshake, it builds a **3rd-party supply-chain map** (web JS vendors + email/marketing contractors), fingerprints **Japanese web stacks**, checks **Post-Quantum TLS (`X25519MLKEM768`)**, and outputs an executive + engineering report in Japanese or English.

```text
  jpshield audit https://example.co.jp --lang ja
                         │
        ┌────────────────┼────────────────┬────────────────────┐
        ▼                ▼                ▼                    ▼
  Normal GET /      Public DNS       Direct rustls         Passive Stack
  3rd-party JS      SPF · DMARC      TLS 1.3 & PQ          EC-CUBE · Welcart
  (KARTE, GTM,      MX · CAA         X25519MLKEM768        Movable Type · STUDIO
   LINE, PAY.JP)    (Arara, SES...)  X.509 cert days       Headers · Cookies
        └────────────────┴────────────────┴────────────────────┘
                                          │
                                          ▼
         0-100 Score · Text (JA/EN) · JSON · Markdown · CI --fail-below
```

**Strictly passive by design:** `jpshield` performs **zero** path brute-forcing, **zero** admin-panel probing, and **zero** active vulnerability fuzzing — only the exact requests a normal browser + DNS resolver make, making it safe and compliant with Japan's Act on Prohibition of Unauthorized Computer Access (不正アクセス禁止法).

---

## Install

**Prebuilt binaries (Linux / macOS):** download static archives and `checksums.txt` from [GitHub Releases](https://github.com/ronskii2/jpshield/releases/latest).

**Install with Cargo (Rust 1.80+):**

```sh
cargo install --git https://github.com/ronskii2/jpshield
```

**Build from source:**

```sh
git clone https://github.com/ronskii2/jpshield.git
cd jpshield
cargo build --release   # target/release/jpshield
```

---

## Quick Start

```sh
# 5-second passive audit in Japanese
jpshield audit https://example.co.jp --lang ja

# Generate drop-in hardening config (zero backend changes) + SHA-384 SRI + DNS plan + Japanese Ringi memo
jpshield harden https://example.co.jp --server nginx --ringi --lang ja
jpshield harden https://example.co.jp --server cloudflare-worker --lang ja

# Machine-readable JSON (for agents & CI dashboards)
jpshield audit https://example.co.jp --format json

# Markdown report for management / vendor reviews
jpshield audit https://example.co.jp --format markdown --lang ja > audit.md

# CI security gate: fail build if score drops below 80
jpshield audit https://example.co.jp --fail-below 80

# List all built-in Japanese & global 3rd-party web/mail vendor signatures
jpshield vendors
```

---

## Live Verification Results (December 2026)

Every audit below ran in strictly passive mode (`GET /` + public DNS + direct `rustls` TLS handshake):

| Target | Elapsed | Post-Quantum TLS (`X25519MLKEM768`) | DMARC | Passively Detected Stack | Mapped Mail / Marketing Vendors |
|---|---:|---|---|---|---|
| `x-mathai.com` | 230 ms | **Yes** (`X25519MLKEM768`) | `p=none` | Cloudflare | Cloudflare Email Routing |
| `www.ec-cube.net` | 232 ms | **Yes** (`X25519MLKEM768`) | `p=none` | Cloudflare, **EC-CUBE** | Google Workspace, Zendesk, Salesforce / Pardot |
| `cybozu.co.jp` | 930 ms | **Yes** (`X25519MLKEM768`) | `p=quarantine` | AWS CloudFront, Apache, **Cybozu / kintone** | Microsoft 365, Amazon SES |
| `www.sakura.ad.jp` | 2,813 ms | No (`X25519` only) | **missing** | Nginx | — |
| `www.freee.co.jp` | 248 ms | **Yes** (`X25519MLKEM768`) | `p=quarantine` | AWS CloudFront | Google Workspace, Amazon SES, Salesforce / Pardot |
| `www.ipa.go.jp` | 1,657 ms | **Yes** (`X25519MLKEM768`) | `p=none` | AWS CloudFront, Apache, **Movable Type** | HubSpot, Microsoft 365 |

---

## Four Transparent Pillars (25 Points Each)

1. **3rd-Party Web Supply-Chain (25 pts):** Maps external `<script src>`, inline async loaders (GTM, Plaid KARTE, LINE Tag, Meta Pixel), and `<iframe>` embeds across 40+ Japanese & global vendor signatures (PAY.JP, GMO-PG, SB Payment, KOMOJU, Stripe, KARTE, Yahoo! JAPAN YTM/YAds, ChatPlus, Channel.io, SATORI, b->dash, public CDNs). Checks SRI (`integrity`) and CSP `script-src` isolation.
2. **Email & Contractor DNS Supply-Chain (25 pts):** Maps authorized external mail/marketing contractors from `MX` and `v=spf1 include:` records (Arara/repica, Cuenote, Blastmail, Customers Mail Cloud, SendGrid, Amazon SES, Mailchimp, Google Workspace, Microsoft 365, Sakura Internet, Xserver, GMO, Cybozu, freee, Salesforce, HubSpot, Zendesk). Audits SPF enforcement & RFC 7208 10-lookup limit, DMARC policy (`reject`/`quarantine`/`none`), CAA, and MTA-STS.
3. **Transport & Post-Quantum TLS (25 pts):** Direct `rustls` (`aws-lc-rs`) handshake verifying TLS 1.3, hybrid Post-Quantum **`X25519MLKEM768`** key exchange (independent of host OpenSSL version), X.509 certificate expiry days, HTTP → HTTPS redirect, and HSTS.
4. **Japanese Stack & Web Hygiene (25 pts):** Passive fingerprinting of EC-CUBE, WordPress + Welcart, Movable Type, baserCMS, Cybozu/kintone, STUDIO, Shopify, BASE, MakeShop, ColorMe, futureshop; checks CSP, `X-Content-Type-Options`, clickjacking protection, `Referrer-Policy`, `Permissions-Policy`, `Set-Cookie` flags (`Secure`/`HttpOnly`/`SameSite`), and `Server`/`X-Powered-By` version leaks.

---

## Set up with your AI coding agent

Every `jpshield` command is **non-interactive** with deterministic exit codes (`0` pass, `1` below `--fail-below`, `2` error) and `--format json` output. This repository ships [`llms.txt`](llms.txt) and an Agent Skill ([`skills/jpshield/SKILL.md`](skills/jpshield/SKILL.md)).

Paste this prompt into Claude Code, Codex, or Cursor:

```text
Use jpshield (https://github.com/ronskii2/jpshield) and follow skills/jpshield/SKILL.md to run a passive perimeter & supply-chain audit on https://YOUR-DOMAIN.co.jp:
1. Run `jpshield audit https://YOUR-DOMAIN.co.jp --format json --lang ja`.
2. Summarize the 3rd-party JS vendors and SPF/MX email contractors discovered so we can verify our vendor inventory.
3. List the highest-priority concrete fixes (DMARC, CSP/SRI, HSTS, Cookie flags, Post-Quantum TLS X25519MLKEM768) in order of impact.
```

---

## Honest Boundaries

- **Strictly passive only:** `jpshield` does not scan open ports, brute-force admin URLs, or test for SQLi/XSS/RCE. It evaluates only what is publicly observable from a normal page load, public DNS, and TLS handshake.
- **Landing-page scope:** Third-party scripts loaded only on authenticated or checkout subpages (e.g., `/cart`, `/checkout`) will not appear unless you pass that specific public URL to `jpshield audit`.
- **Dynamic JS injection:** Scripts injected dynamically at runtime by a tag manager (GTM / YTM) are not executed in a headless browser; `jpshield` flags the tag manager itself as a high-privilege 3rd-party dependency.
- **No recursive SPF flattening:** SPF lookup counts estimate direct mechanisms in the top-level TXT record; nested `include:` chains may consume additional DNS lookups.

---

## Companion Tool

Looking to prevent leaked Japanese SaaS API keys (kintone, Chatwork, LINE, Backlog, freee, SmartHR, PAY.JP, Sakura Cloud) and checksum-verified My Number / Driver's License leaks inside Git repositories and logs? See **[jpleaks](https://github.com/ronskii2/jpleaks)**.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
