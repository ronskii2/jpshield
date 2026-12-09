use std::collections::BTreeSet;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Serialize;
use sha2::{Digest, Sha384};

use crate::model::{AuditReport, Lang};
use crate::report::compute_grade;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServerTarget {
    Nginx,
    Apache,
    Caddy,
    CloudflareWorker,
}

impl ServerTarget {
    pub fn label(&self) -> &'static str {
        match self {
            ServerTarget::Nginx => "Nginx",
            ServerTarget::Apache => "Apache HTTP Server",
            ServerTarget::Caddy => "Caddy v2",
            ServerTarget::CloudflareWorker => "Cloudflare Worker",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SriRecommendation {
    pub vendor: String,
    pub url: String,
    pub integrity: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HardenPlan {
    pub target: String,
    pub server: ServerTarget,
    pub current_score: u8,
    pub current_grade: String,
    pub projected_score: u8,
    pub projected_grade: String,
    pub csp_report_only: String,
    pub server_config: String,
    pub dns_recommendations: Vec<String>,
    pub sri_recommendations: Vec<SriRecommendation>,
    pub ringi_memo_ja: Option<String>,
}

/// Build a safe, non-breaking CSP-Report-Only header tailored to the site's discovered third-party hosts.
pub fn build_tailored_csp(report: &AuditReport) -> String {
    let mut script_origins: BTreeSet<String> = BTreeSet::new();
    let mut frame_origins: BTreeSet<String> = BTreeSet::new();

    if let Some(ref sc) = report.supply_chain {
        for v in &sc.recognized_vendors {
            let origin = format!("https://{}", v.host);
            if v.element == "iframe" {
                frame_origins.insert(origin);
            } else {
                script_origins.insert(origin);
            }
        }
        for h in &sc.unrecognized_script_hosts {
            script_origins.insert(format!("https://{}", h));
        }
    }

    let mut script_src = vec!["'self'".to_string(), "'unsafe-inline'".to_string()];
    script_src.extend(script_origins);

    let mut parts = vec![
        "default-src 'self'".to_string(),
        format!("script-src {}", script_src.join(" ")),
        "style-src 'self' 'unsafe-inline' https:".to_string(),
        "img-src 'self' data: https:".to_string(),
        "font-src 'self' data: https:".to_string(),
        "connect-src 'self' https:".to_string(),
        "object-src 'none'".to_string(),
        "base-uri 'self'".to_string(),
        "frame-ancestors 'self'".to_string(),
    ];

    if !frame_origins.is_empty() {
        let mut frame_src = vec!["'self'".to_string()];
        frame_src.extend(frame_origins);
        parts.push(format!("frame-src {}", frame_src.join(" ")));
    }

    parts.join("; ")
}

/// Fetch static public CDN scripts (GET only) and compute exact SHA-384 SRI hashes.
pub async fn compute_sri_hashes(report: &AuditReport, timeout_secs: u64) -> Vec<SriRecommendation> {
    let mut results = Vec::new();
    let sc = match &report.supply_chain {
        Some(s) => s,
        None => return results,
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.min(10)))
        .user_agent(format!(
            "jpshield/{} (sri-hash-check; +https://github.com/ronskii2/jpshield)",
            env!("CARGO_PKG_VERSION")
        ))
        .build()
    {
        Ok(c) => c,
        Err(_) => return results,
    };

    for v in &sc.recognized_vendors {
        if v.category != "public_cdn" || v.element != "script" || v.has_sri {
            continue;
        }
        if let Ok(resp) = client.get(&v.sample_url).send().await {
            if resp.status().is_success() {
                if let Ok(bytes) = resp.bytes().await {
                    if !bytes.is_empty() && bytes.len() <= 5 * 1024 * 1024 {
                        let digest = Sha384::digest(&bytes);
                        let integrity = format!("sha384-{}", BASE64.encode(digest));
                        let snippet = format!(
                            r#"<script src="{}" integrity="{}" crossorigin="anonymous"></script>"#,
                            v.sample_url, integrity
                        );
                        results.push(SriRecommendation {
                            vendor: v.vendor.clone(),
                            url: v.sample_url.clone(),
                            integrity,
                            snippet,
                        });
                    }
                }
            }
        }
    }

    results
}

pub fn generate_server_config(server: ServerTarget, csp: &str, report: &AuditReport) -> String {
    let needs_pq_tls = report
        .tls
        .as_ref()
        .map(|t| !t.pq_x25519mlkem768)
        .unwrap_or(false);

    match server {
        ServerTarget::Nginx => {
            let mut cfg = String::new();
            cfg.push_str(
                "# Generated by jpshield harden (Nginx) — drop into your server {} block\n",
            );
            cfg.push_str("# Zero backend/application code changes required. Rollback: remove this include.\n\n");
            cfg.push_str("server_tokens off;\n");
            if needs_pq_tls {
                cfg.push_str("\n# Hybrid Post-Quantum TLS 1.3 (requires OpenSSL 3.5+ / Debian 13 / Ubuntu 26.04 / Alpine 3.22+)\n");
                cfg.push_str("ssl_protocols TLSv1.3 TLSv1.2;\n");
                cfg.push_str("ssl_ecdh_curve X25519MLKEM768:X25519;\n");
            }
            cfg.push_str("\n# Security headers\n");
            cfg.push_str("add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n");
            cfg.push_str("add_header X-Content-Type-Options \"nosniff\" always;\n");
            cfg.push_str("add_header X-Frame-Options \"SAMEORIGIN\" always;\n");
            cfg.push_str(
                "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n",
            );
            cfg.push_str("add_header Permissions-Policy \"camera=(), microphone=(), geolocation=()\" always;\n");
            cfg.push_str(&format!(
                "# Start with Report-Only to verify zero breakage; promote to Content-Security-Policy once clean\nadd_header Content-Security-Policy-Report-Only \"{}\" always;\n",
                csp
            ));
            cfg.push_str(
                "\n# Hide PHP / upstream runtime version banners and harden session cookies\n",
            );
            cfg.push_str("proxy_hide_header X-Powered-By;\n");
            cfg.push_str("fastcgi_hide_header X-Powered-By;\n");
            cfg.push_str("proxy_cookie_flags ~ secure httponly samesite=lax;\n");
            cfg
        }
        ServerTarget::Apache => {
            let mut cfg = String::new();
            cfg.push_str("# Generated by jpshield harden (Apache) — requires mod_headers\n");
            cfg.push_str("# Drop into VirtualHost *:443 or .htaccess (ServerTokens/ServerSignature belong in main config)\n\n");
            cfg.push_str("ServerTokens Prod\n");
            cfg.push_str("ServerSignature Off\n\n");
            cfg.push_str("<IfModule mod_headers.c>\n");
            cfg.push_str("  Header always unset X-Powered-By\n");
            cfg.push_str("  Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n");
            cfg.push_str("  Header always set X-Content-Type-Options \"nosniff\"\n");
            cfg.push_str("  Header always set X-Frame-Options \"SAMEORIGIN\"\n");
            cfg.push_str(
                "  Header always set Referrer-Policy \"strict-origin-when-cross-origin\"\n",
            );
            cfg.push_str("  Header always set Permissions-Policy \"camera=(), microphone=(), geolocation=()\"\n");
            cfg.push_str(&format!(
                "  # Start with Report-Only; promote to Content-Security-Policy after confirming zero violations\n  Header always set Content-Security-Policy-Report-Only \"{}\"\n",
                csp
            ));
            cfg.push_str("  # Conditionally append missing cookie flags without duplicating existing attributes\n");
            cfg.push_str("  Header edit* Set-Cookie \"^((?!;\\s*[Ss]ecure).)*$\" \"$0; Secure\"\n");
            cfg.push_str("  Header edit* Set-Cookie \"^((?!;\\s*[Hh]ttp[Oo]nly).)*$\" \"$0; HttpOnly\"\n");
            cfg.push_str("  Header edit* Set-Cookie \"^((?!;\\s*[Ss]ame[Ss]ite=).)*$\" \"$0; SameSite=Lax\"\n");
            cfg.push_str("</IfModule>\n");
            cfg
        }
        ServerTarget::Caddy => {
            [
                "# Generated by jpshield harden (Caddy v2) — drop into your site block",
                "header {",
                "    -Server",
                "    -X-Powered-By",
                "    Strict-Transport-Security \"max-age=31536000; includeSubDomains\"",
                "    X-Content-Type-Options \"nosniff\"",
                "    X-Frame-Options \"SAMEORIGIN\"",
                "    Referrer-Policy \"strict-origin-when-cross-origin\"",
                "    Permissions-Policy \"camera=(), microphone=(), geolocation=()\"",
                "    # Promote to Content-Security-Policy once verified",
                &format!("    Content-Security-Policy-Report-Only \"{}\"", csp),
                "}",
                "",
            ]
            .join("\n")
        }
        ServerTarget::CloudflareWorker => {
            [
                "// Generated by jpshield harden (Cloudflare Worker)",
                "// Attach to your zone route to harden legacy EC-CUBE / WordPress / Movable Type sites with ZERO origin changes.",
                "export default {",
                "  async fetch(request) {",
                "    const response = await fetch(request);",
                "    const headers = new Headers(response.headers);",
                "    headers.delete(\"X-Powered-By\");",
                "    headers.set(\"Strict-Transport-Security\", \"max-age=31536000; includeSubDomains\");",
                "    headers.set(\"X-Content-Type-Options\", \"nosniff\");",
                "    headers.set(\"X-Frame-Options\", \"SAMEORIGIN\");",
                "    headers.set(\"Referrer-Policy\", \"strict-origin-when-cross-origin\");",
                "    headers.set(\"Permissions-Policy\", \"camera=(), microphone=(), geolocation=()\");",
                "    // Start in Report-Only mode; switch header name to Content-Security-Policy once verified",
                &format!(
                    "    headers.set(\"Content-Security-Policy-Report-Only\", \"{}\");",
                    csp
                ),
                "    return new Response(response.body, {",
                "      status: response.status,",
                "      statusText: response.statusText,",
                "      headers,",
                "    });",
                "  },",
                "};",
                "",
            ]
            .join("\n")
        }
    }
}

pub fn build_dns_recommendations(report: &AuditReport) -> Vec<String> {
    let mut recs = Vec::new();
    let dns = match &report.dns {
        Some(d) => d,
        None => return recs,
    };

    if dns.spf_policy == "missing" {
        recs.push(format!(
            "{}  TXT  \"v=spf1 -all\"  # Replace with authorized mail/SaaS includes before enabling -all",
            dns.domain
        ));
    } else if dns.spf_policy.contains("softfail") || dns.spf_policy.contains("pass-all") {
        if let Some(ref cur) = dns.spf_record {
            let hardened = cur.replace("~all", "-all").replace("+all", "-all");
            recs.push(format!("{}  TXT  \"{}\"", dns.domain, hardened));
        }
    }

    if dns.dmarc_policy == "missing" {
        recs.push(format!(
            "_dmarc.{}  TXT  \"v=DMARC1; p=none; rua=mailto:dmarc@{}; adkim=r; aspf=r; pct=100\"  # Step 1: monitor for 2 weeks, then change p=none -> p=quarantine -> p=reject",
            dns.domain, dns.domain
        ));
    } else if dns.dmarc_policy.starts_with("none") {
        if let Some(ref cur) = dns.dmarc_record {
            let next = cur.replace("p=none", "p=quarantine");
            recs.push(format!(
                "_dmarc.{}  TXT  \"{}\"  # Promote to p=reject after verifying DKIM alignment",
                dns.domain, next
            ));
        }
    } else if dns.dmarc_policy == "quarantine" {
        if let Some(ref cur) = dns.dmarc_record {
            let next = cur.replace("p=quarantine", "p=reject");
            recs.push(format!("_dmarc.{}  TXT  \"{}\"", dns.domain, next));
        }
    }

    if dns.caa_records.is_empty() {
        recs.push(format!(
            "{}  CAA  0 issue \"letsencrypt.org\"  # Adjust to your actual CA (e.g., pki.goog, digicert.com, sectigo.com)",
            dns.domain
        ));
    }

    recs
}

pub fn estimate_projected_score(report: &AuditReport) -> (u8, String) {
    let mut projected = report.score as i32;
    for f in &report.findings {
        let gain = match f.id.as_str() {
            "supply-chain-no-csp-script-src" => 10,
            "supply-chain-cdn-missing-sri" => 5,
            "web-missing-csp" => 6,
            "web-missing-nosniff" => 3,
            "web-missing-frame-protection" => 4,
            "web-version-disclosure" => 3,
            "web-insecure-cookies" => 4,
            "tls-missing-hsts" => 4,
            "tls-no-pq-mlkem768" => 4,
            "dns-missing-spf" | "dns-spf-pass-all" => 10,
            "dns-missing-dmarc" => 10,
            "dns-dmarc-none" => 5,
            "dns-missing-caa" => 2,
            _ => 0,
        };
        projected += gain;
    }
    let clamped = projected.clamp(report.score as i32, 98) as u8;
    let grade = compute_grade(clamped, 100);
    (clamped, grade)
}

pub fn build_ringi_memo_ja(plan: &HardenPlan, report: &AuditReport) -> String {
    let vendors_list = report
        .supply_chain
        .as_ref()
        .map(|sc| {
            let unique: BTreeSet<String> = sc
                .recognized_vendors
                .iter()
                .map(|v| format!("{} ({})", v.vendor, v.host))
                .collect();
            if unique.is_empty() {
                "なし".to_string()
            } else {
                unique.into_iter().collect::<Vec<_>>().join("、")
            }
        })
        .unwrap_or_else(|| "未調査".to_string());

    let mail_list = report
        .dns
        .as_ref()
        .map(|d| {
            if d.mail_vendors.is_empty() {
                "外部SaaS検出なし".to_string()
            } else {
                d.mail_vendors
                    .iter()
                    .map(|v| v.vendor.clone())
                    .collect::<Vec<_>>()
                    .join("、")
            }
        })
        .unwrap_or_else(|| "未調査".to_string());

    let delta = plan.projected_score.saturating_sub(plan.current_score);
    format!(
        "【社内提案・稟議メモ】Webセキュリティ設定強化（アプリ改修なし・低リスク導入）\n\
========================================================================\n\
対象サイト: {target}\n\
現状スコア: {cur}/100（グレード {cur_g}） → 導入後見込み: {proj}/100（グレード {proj_g}、+{delta}点）\n\
導入方式:   {server} の設定追加およびDNSレコード更新のみ（既存アプリコードの改修なし）\n\
\n\
1. 背景・確認されたリスク\n\
   パッシブ診断（通常閲覧・公開DNS・TLS確認のみ）の結果、以下が確認されました。\n\
   - 検出された外部Webベンダー: {vendors}\n\
   - 検出された外部メール委託先: {mail}\n\
   - 検出事項数: {cnt} 件（CSP / HSTS / DMARC / Cookie保護 / 耐量子TLS 等）\n\
\n\
2. 実施内容（既存機能への影響ゼロ設計）\n\
   (1) {server} へセキュリティヘッダーを追加（30行程度の設定追加のみ）。\n\
       CSPは既存の外部ベンダーをすべて許可した Report-Only モードから開始するため、\n\
       計測タグ・決済・既存画面の動作を阻害しません。\n\
   (2) 公開DNSの SPF / DMARC / CAA を段階的に強化（なりすましメール防止）。\n\
   (3) 必要に応じて公開CDNスクリプトへ SRI（改ざん検知ハッシュ）を付与。\n\
\n\
3. 安全性・切り戻し手順\n\
   - 外部の独自バイナリやSaaSを本番サーバーへ組み込む必要はありません。\n\
   - 万一問題が生じた場合は追加した設定ブロックを削除・リロードするだけで10秒以内に切り戻し可能です。\n\
   - 費用: 0円（標準機能の有効化のみ）。\n",
        target = plan.target,
        cur = plan.current_score,
        cur_g = plan.current_grade,
        proj = plan.projected_score,
        proj_g = plan.projected_grade,
        delta = delta,
        server = plan.server.label(),
        vendors = vendors_list,
        mail = mail_list,
        cnt = report.findings.len(),
    )
}

pub fn build_harden_plan(
    report: &AuditReport,
    server: ServerTarget,
    sri_recommendations: Vec<SriRecommendation>,
    include_ringi: bool,
) -> HardenPlan {
    let csp = build_tailored_csp(report);
    let server_config = generate_server_config(server, &csp, report);
    let dns_recommendations = build_dns_recommendations(report);
    let (projected_score, projected_grade) = estimate_projected_score(report);

    let mut plan = HardenPlan {
        target: report.target.clone(),
        server,
        current_score: report.score,
        current_grade: report.grade.clone(),
        projected_score,
        projected_grade,
        csp_report_only: csp,
        server_config,
        dns_recommendations,
        sri_recommendations,
        ringi_memo_ja: None,
    };

    if include_ringi {
        plan.ringi_memo_ja = Some(build_ringi_memo_ja(&plan, report));
    }

    plan
}

pub fn print_harden_plan(plan: &HardenPlan, lang: Lang) {
    let delta = plan.projected_score.saturating_sub(plan.current_score);
    match lang {
        Lang::Ja => {
            println!(
                "jpshield harden — {} ({} 向け設定自動生成)",
                plan.target,
                plan.server.label()
            );
            println!("{}", "=".repeat(76));
            println!(
                "現状スコア: {}/100 ({})  →  適用後見込み: {}/100 ({}, +{}点)",
                plan.current_score,
                plan.current_grade,
                plan.projected_score,
                plan.projected_grade,
                delta
            );
            println!("※ 本番環境への外部バイナリ導入不要・既存アプリ改修なしでそのまま貼り付け可能です。\n");
            println!("--- 1. {} 設定スニペット ---", plan.server.label());
            println!("{}", plan.server_config);
        }
        Lang::En => {
            println!(
                "jpshield harden — {} (drop-in {} config)",
                plan.target,
                plan.server.label()
            );
            println!("{}", "=".repeat(76));
            println!(
                "Current Score: {}/100 ({})  ->  Projected: {}/100 ({}, +{} pts)",
                plan.current_score,
                plan.current_grade,
                plan.projected_score,
                plan.projected_grade,
                delta
            );
            println!(
                "Zero third-party binaries in production; zero origin backend code changes.\n"
            );
            println!("--- 1. {} Config Snippet ---", plan.server.label());
            println!("{}", plan.server_config);
        }
    }

    if !plan.sri_recommendations.is_empty() {
        match lang {
            Lang::Ja => println!("--- 2. 自動計算された SRI タグ (SHA-384) ---"),
            Lang::En => println!("--- 2. Computed SRI Script Tags (SHA-384) ---"),
        }
        for s in &plan.sri_recommendations {
            println!("# {}\n{}\n", s.vendor, s.snippet);
        }
    }

    if !plan.dns_recommendations.is_empty() {
        match lang {
            Lang::Ja => println!("--- 3. DNS 強化レコード案 (SPF / DMARC / CAA) ---"),
            Lang::En => println!("--- 3. Recommended DNS Records (SPF / DMARC / CAA) ---"),
        }
        for d in &plan.dns_recommendations {
            println!("{}", d);
        }
        println!();
    }

    if let Some(ref memo) = plan.ringi_memo_ja {
        println!("{}", memo);
    }
}
