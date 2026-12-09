# jpshield

[![CI](https://github.com/ronskii2/jpshield/actions/workflows/ci.yml/badge.svg)](https://github.com/ronskii2/jpshield/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ronskii2/jpshield)](https://github.com/ronskii2/jpshield/releases/latest)
[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](Cargo.toml)

> **[English README is here (README.md)](./README.md)**

**jpshield** は、日本のWebサイト・SaaS利用環境向けに設計された **厳格パッシブ型・5秒セキュリティ監査CLI（Rust単一バイナリ）** です。通常の `GET /`、公開DNS（`TXT`/`MX`/`CAA`/`_dmarc`/`_mta-sts`）、および `rustls`（`aws-lc-rs`）による直接TLSハンドシェイクだけを使い、**外部JS／メール配信委託先のサプライチェーン可視化**、**国内CMS/ECスタック判定**、**耐量子ハイブリッドTLS（`X25519MLKEM768`）対応チェック** を日本語レポートとして出力します。

```text
  jpshield audit https://example.co.jp --lang ja
                         │
        ┌────────────────┼────────────────┬────────────────────┐
        ▼                ▼                ▼                    ▼
  通常 GET /        公開DNS照会      rustls 直接TLS        パッシブ判定
  外部JSマップ      SPF · DMARC      TLS 1.3 & 耐量子      EC-CUBE · Welcart
  (KARTE, GTM,      MX · CAA         X25519MLKEM768        Movable Type · STUDIO
   LINE, PAY.JP)    (アララ, SES等)  証明書残日数          ヘッダー・Cookie
        └────────────────┴────────────────┴────────────────────┘
                                          │
                                          ▼
         0-100 スコア · 日本語/英語レポート · JSON · Markdown · CIゲート
```

**設計上「厳格パッシブ」に徹しています：** 管理画面の総当たり探索、脆弱性ファジング、ポートスキャン等の能動的攻撃は一切行いません。ブラウザの通常閲覧とDNS参照と同じ通信のみのため、不正アクセス禁止法に抵触せず自社サイトや委託先確認に安全に利用できます。

---

## インストール

- **ビルド済みバイナリ（Linux / macOS）：** [GitHub Releases](https://github.com/ronskii2/jpshield/releases/latest) からダウンロード
- **Cargo（Rust 1.80+）：**
  ```sh
  cargo install --git https://github.com/ronskii2/jpshield
  ```

---

## クイックスタート

```sh
# 5秒パッシブ監査（日本語レポート）
jpshield audit https://example.co.jp --lang ja

# アプリ改修ゼロの適用設定を自動生成（Nginx / Apache / Caddy / Cloudflare Worker）＋ SRI自動計算 ＋ 社内稟議メモ
jpshield harden https://example.co.jp --server nginx --ringi --lang ja
jpshield harden https://example.co.jp --server cloudflare-worker --lang ja

# JSON出力（AIエージェント・ダッシュボード連携）
jpshield audit https://example.co.jp --format json

# 経営層・委託先棚卸し向け Markdown レポート
jpshield audit https://example.co.jp --format markdown --lang ja > audit.md

# CIゲート：スコアが80点未満なら終了コード1で落とす
jpshield audit https://example.co.jp --fail-below 80

# 内蔵ベンダー辞書一覧を表示
jpshield vendors
```

---

## 実測検証結果（2026年12月・厳格パッシブ実行）

| 対象サイト | 所要時間 | 耐量子TLS (`X25519MLKEM768`) | DMARC | パッシブ検出スタック | DNSから検出したメール・委託先ベンダー |
|---|---:|---|---|---|---|
| `x-mathai.com` | 230 ms | **対応** (`X25519MLKEM768`) | `p=none` | Cloudflare | Cloudflare Email Routing |
| `www.ec-cube.net` | 232 ms | **対応** (`X25519MLKEM768`) | `p=none` | Cloudflare, **EC-CUBE** | Google Workspace, Zendesk, Salesforce / Pardot |
| `cybozu.co.jp` | 930 ms | **対応** (`X25519MLKEM768`) | `p=quarantine` | AWS CloudFront, Apache, **Cybozu / kintone** | Microsoft 365, Amazon SES |
| `www.sakura.ad.jp` | 2,813 ms | 未対応 (`X25519` のみ) | **未設定** | Nginx | — |
| `www.freee.co.jp` | 248 ms | **対応** (`X25519MLKEM768`) | `p=quarantine` | AWS CloudFront | Google Workspace, Amazon SES, Salesforce / Pardot |
| `www.ipa.go.jp` | 1,657 ms | **対応** (`X25519MLKEM768`) | `p=none` | AWS CloudFront, Apache, **Movable Type** | HubSpot, Microsoft 365 |

---

## 4つの評価領域（各25点・計100点）

1. **外部JS・Webサプライチェーン（25点）**：`<script src>`、インライン非同期ローダー（GTM / Plaid KARTE / LINE Tag / Meta Pixel）、`<iframe>` を解析し、40種以上の国内・海外ベンダー（PAY.JP、GMO-PG、SBペイメント、KOMOJU、KARTE、Yahoo!タグマネージャ、チャットプラス、チャネルトーク、SATORI、b->dash 等）をマップ化。SRIとCSP `script-src` の有無を評価します。
2. **メール・委託先DNS（25点）**：`MX` と `v=spf1 include:` から外部メール・配信委託先（アララ／repica、Cuenote、ブラストメール、Customers Mail Cloud、SendGrid、Amazon SES、Google Workspace、Microsoft 365、さくらインターネット、エックスサーバー、GMO、Cybozu、freee 等）を一覧化。SPF ポリシー・10参照上限、DMARC（`reject`/`quarantine`/`none`）、CAA、MTA-STS を検査します。
3. **TLS・耐量子暗号（25点）**：OSのOpenSSLに依存しない `rustls`（`aws-lc-rs`）で直接ハンドシェイクし、TLS 1.3、ハイブリッド耐量子鍵交換 **`X25519MLKEM768`**、証明書残日数、HTTP→HTTPSリダイレクト、HSTS を検証します。
4. **国内スタック・Web衛生（25点）**：EC-CUBE、WordPress＋Welcart、Movable Type、baserCMS、Cybozu/kintone、STUDIO、Shopify、BASE、MakeShop、カラーミー、futureshop をパッシブ検出し、CSP・`nosniff`・クリックジャッキング対策・Cookie属性（`Secure`/`HttpOnly`/`SameSite`）・バージョン露出を診断します。

---

## AIコーディングエージェントでの活用

[`llms.txt`](llms.txt) と Agent Skill（[`skills/jpshield/SKILL.md`](skills/jpshield/SKILL.md)）を同梱しています。

```text
jpshield (https://github.com/ronskii2/jpshield) の skills/jpshield/SKILL.md に従って https://YOUR-DOMAIN.co.jp をパッシブ監査してください：
1. `jpshield audit https://YOUR-DOMAIN.co.jp --format json --lang ja` を実行。
2. 検出された外部JSベンダーとSPF/MXメール委託先の一覧をまとめ、委託先台帳の抜け漏れを確認。
3. DMARC・CSP/SRI・HSTS・Cookie属性・耐量子TLS (X25519MLKEM768) の優先修正手順を提示。
```

## 正直な限界（Honest Boundaries）

- **厳格パッシブ専用**：ポートスキャンや管理画面URL探索、SQLi/XSSの能動テストは行いません。
- **対象ページの制約**：ログイン後や決済画面でのみ読み込まれる外部JSは、該当する公開URLを指定しない限り検出されません。
- **タグマネージャ内の動的ロード**：GTM / YTM 内部から動的に注入される後段スクリプトはヘッドレス実行を行わないため、タグマネージャ自体を高権限依存として警告します。

## 姉妹ツール

Gitリポジトリやログからの国内SaaSキー（kintone, Chatwork, LINE, Backlog, freee, SmartHR, PAY.JP, さくらのクラウド等）およびマイナンバー漏洩防止には **[jpleaks](https://github.com/ronskii2/jpleaks)** を併用できます。

## ライセンス

[MIT](LICENSE-MIT) / [Apache-2.0](LICENSE-APACHE) デュアルライセンス。
