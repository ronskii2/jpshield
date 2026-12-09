---
name: jpshield
description: Run a strictly passive Japanese web perimeter, 3rd-party supply-chain (JS + SPF/MX vendors), Japanese CMS/EC stack, and Post-Quantum TLS (X25519MLKEM768) audit on a target domain or URL.
---

# jpshield Passive Audit Procedure

Use this procedure when asked to audit a Japanese website's external security posture, third-party vendor footprint, email authentication (SPF/DMARC), or Post-Quantum TLS readiness.

## Safety Axiom

`jpshield` is strictly passive (normal `GET /`, public DNS `TXT`/`MX`/`CAA`/`_dmarc`/`_mta-sts`, standard TLS handshake). Never combine it with unauthorized active scanning or path brute-forcing against third-party sites without explicit written authorization.

## Step 1: Verify or Install `jpshield`

```sh
jpshield --version
```

If missing, install from GitHub Releases (`https://github.com/ronskii2/jpshield/releases/latest`) or `cargo install --git https://github.com/ronskii2/jpshield`.

## Step 2: Run the Passive Audit

```sh
jpshield audit https://TARGET-DOMAIN --format json --lang ja
```

For a human-readable Markdown report ready to share with leadership or security reviewers:

```sh
jpshield audit https://TARGET-DOMAIN --format markdown --lang ja > audit-report.md
```

To generate a drop-in, zero-origin-code-change hardening config (Nginx, Apache, Caddy, or Cloudflare Worker) with tailored `Content-Security-Policy-Report-Only`, computed SHA-384 SRI tags, DNS upgrade records, and a Japanese internal approval memo (`--ringi`):

```sh
jpshield harden https://TARGET-DOMAIN --server nginx --ringi --lang ja
```

## Step 3: Present Actionable Output

Summarize clearly in the user's language:
1. **Overall score & pillar breakdown** (`supply_chain`, `dns_email`, `tls_transport`, `web_hygiene`).
2. **3rd-Party Vendor Inventory discovered:**
   - Web JS / iframe / inline-loader vendors (flagging high-privilege tag managers, CX tools like KARTE, payment JS, and public CDNs missing SRI).
   - Email / marketing contractors authorized in SPF/MX (e.g., Arara, SendGrid, SES, Google Workspace, Microsoft 365, HubSpot, Salesforce).
3. **Post-Quantum TLS status:** whether `X25519MLKEM768` was negotiated or classical-only.
4. **Top prioritized fixes** ordered by severity (`CRITICAL` -> `HIGH` -> `MEDIUM` -> `LOW`), keeping Honest Boundaries explicit.
