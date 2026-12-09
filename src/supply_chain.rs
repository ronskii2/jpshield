use std::collections::BTreeSet;

use regex::Regex;
use url::Url;

use crate::model::{AuditFinding, PillarScore, Severity, SupplyChainSummary, ThirdPartyVendorHit};
use crate::vendors::match_web_vendor;

/// Extract a rough registrable domain (handles JP 2nd-level TLDs like .co.jp, .ne.jp, .or.jp, .go.jp, .ac.jp).
pub fn registrable_domain(host: &str) -> String {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() <= 2 {
        return lower;
    }
    let last2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    const MULTI_TLDS: &[&str] = &[
        "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "gr.jp", "lg.jp", "co.uk", "org.uk",
        "com.au",
    ];
    if MULTI_TLDS.contains(&last2.as_str()) && parts.len() >= 3 {
        return format!(
            "{}.{}.{}",
            parts[parts.len() - 3],
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        );
    }
    last2
}

pub fn analyze_supply_chain(
    base_url: &Url,
    html: &str,
    csp_restricts_scripts: bool,
    findings: &mut Vec<AuditFinding>,
) -> (SupplyChainSummary, PillarScore) {
    let base_host = base_url.host_str().unwrap_or_default().to_ascii_lowercase();
    let base_reg = registrable_domain(&base_host);

    let script_tag_re = Regex::new(r#"(?is)<script\b([^>]*)>"#).unwrap();
    let iframe_tag_re = Regex::new(r#"(?is)<iframe\b([^>]*)>"#).unwrap();
    let src_attr_re = Regex::new(r#"(?i)\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))"#).unwrap();
    let integrity_re = Regex::new(r#"(?i)\bintegrity\s*=\s*["']sha(?:256|384|512)-"#).unwrap();

    let mut total_external_scripts = 0usize;
    let mut external_scripts_with_sri = 0usize;
    let mut unique_hosts: BTreeSet<String> = BTreeSet::new();
    let mut unrecognized_hosts: BTreeSet<String> = BTreeSet::new();
    let mut recognized_vendors: Vec<ThirdPartyVendorHit> = Vec::new();
    let mut seen_vendor_hosts: BTreeSet<(String, String)> = BTreeSet::new();

    // Scan <script src=...>
    for cap in script_tag_re.captures_iter(html) {
        let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let src_raw = match src_attr_re.captures(attrs) {
            Some(c) => c
                .get(1)
                .or_else(|| c.get(2))
                .or_else(|| c.get(3))
                .map(|m| m.as_str())
                .unwrap_or(""),
            None => continue,
        };
        if src_raw.is_empty() || src_raw.starts_with("data:") {
            continue;
        }
        let resolved = match base_url.join(src_raw) {
            Ok(u) => u,
            Err(_) => continue,
        };
        let host = match resolved.host_str() {
            Some(h) => h.to_ascii_lowercase(),
            None => continue,
        };
        if registrable_domain(&host) == base_reg {
            continue;
        }

        total_external_scripts += 1;
        let has_sri = integrity_re.is_match(attrs);
        if has_sri {
            external_scripts_with_sri += 1;
        }
        unique_hosts.insert(host.clone());

        if let Some(v) = match_web_vendor(&host) {
            if seen_vendor_hosts.insert((v.name.to_string(), host.clone())) {
                recognized_vendors.push(ThirdPartyVendorHit {
                    vendor: v.name.to_string(),
                    category: v.category.to_string(),
                    risk_level: v.risk_level.to_string(),
                    host: host.clone(),
                    element: "script".to_string(),
                    has_sri,
                    sample_url: resolved.to_string(),
                });
            }
        } else {
            unrecognized_hosts.insert(host);
        }
    }

    // Scan <iframe src=...> (e.g. embedded payment / forms / chat)
    for cap in iframe_tag_re.captures_iter(html) {
        let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let src_raw = match src_attr_re.captures(attrs) {
            Some(c) => c
                .get(1)
                .or_else(|| c.get(2))
                .or_else(|| c.get(3))
                .map(|m| m.as_str())
                .unwrap_or(""),
            None => continue,
        };
        if src_raw.is_empty() || src_raw.starts_with("about:") || src_raw.starts_with("javascript:")
        {
            continue;
        }
        let resolved = match base_url.join(src_raw) {
            Ok(u) => u,
            Err(_) => continue,
        };
        let host = match resolved.host_str() {
            Some(h) => h.to_ascii_lowercase(),
            None => continue,
        };
        if registrable_domain(&host) == base_reg {
            continue;
        }
        unique_hosts.insert(host.clone());
        if let Some(v) = match_web_vendor(&host) {
            if seen_vendor_hosts.insert((v.name.to_string(), host.clone())) {
                recognized_vendors.push(ThirdPartyVendorHit {
                    vendor: v.name.to_string(),
                    category: v.category.to_string(),
                    risk_level: v.risk_level.to_string(),
                    host,
                    element: "iframe".to_string(),
                    has_sri: false,
                    sample_url: resolved.to_string(),
                });
            }
        }
    }

    // Scan inline <script> blocks for async third-party bootstrap URLs (e.g., GTM, KARTE, LINE Tag, Meta Pixel).
    // Skip non-executable JSON/JSON-LD/template tags so SEO metadata never triggers false vendor hits.
    let inline_script_re = Regex::new(r#"(?is)<script\b([^>]*)>(.*?)</script>"#).unwrap();
    let non_js_type_re = Regex::new(
        r#"(?i)\btype\s*=\s*["']?\s*(?:application/(?:ld\+)?json|text/template|text/x-template)"#,
    )
    .unwrap();
    let inline_url_re =
        Regex::new(r#"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(/[^\s"'`<>)]*)?"#).unwrap();
    for cap in inline_script_re.captures_iter(html) {
        let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        if non_js_type_re.is_match(attrs) {
            continue;
        }
        let body = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        if body.trim().is_empty() {
            continue;
        }
        for ucap in inline_url_re.captures_iter(body) {
            let full = ucap.get(0).map(|m| m.as_str()).unwrap_or("");
            let host = ucap
                .get(1)
                .map(|m| m.as_str().to_ascii_lowercase())
                .unwrap_or_default();
            if host.is_empty() || registrable_domain(&host) == base_reg {
                continue;
            }
            if let Some(v) = match_web_vendor(&host) {
                unique_hosts.insert(host.clone());
                if seen_vendor_hosts.insert((v.name.to_string(), host.clone())) {
                    total_external_scripts += 1;
                    recognized_vendors.push(ThirdPartyVendorHit {
                        vendor: v.name.to_string(),
                        category: v.category.to_string(),
                        risk_level: v.risk_level.to_string(),
                        host,
                        element: "inline-loader".to_string(),
                        has_sri: false,
                        sample_url: full.to_string(),
                    });
                }
            }
        }
    }

    let mut score: i32 = 25;

    let high_risk_vendor_names: Vec<String> = {
        let mut set = BTreeSet::new();
        for v in &recognized_vendors {
            if v.risk_level == "high" {
                set.insert(v.vendor.clone());
            }
        }
        set.into_iter().collect()
    };

    if total_external_scripts > 0 && !csp_restricts_scripts {
        score -= 10;
        findings.push(AuditFinding {
            id: "supply-chain-no-csp-script-src".to_string(),
            pillar: "supply_chain".to_string(),
            severity: Severity::High,
            title_en: "Third-party JavaScript runs without Content-Security-Policy script-src"
                .to_string(),
            title_ja: "外部JSが Content-Security-Policy (script-src) なしで実行されています"
                .to_string(),
            detail_en: format!(
                "Loaded {} external third-party script(s) across {} domain(s) with no CSP script-src boundary.",
                total_external_scripts,
                unique_hosts.len()
            ),
            detail_ja: format!(
                "{} 個の外部ドメインから {} 本のサードパーティJSを読み込んでいますが、CSP の script-src による制御がありません。",
                unique_hosts.len(),
                total_external_scripts
            ),
            action_en: "Deploy a Content-Security-Policy header restricting script-src to an explicit allowlist of audited vendor origins (start in Report-Only mode)."
                .to_string(),
            action_ja: "許可した外部ベンダーのみに限定する Content-Security-Policy (script-src) を導入してください（まずは Content-Security-Policy-Report-Only から開始推奨）。"
                .to_string(),
        });
    }

    let cdn_without_sri: Vec<&ThirdPartyVendorHit> = recognized_vendors
        .iter()
        .filter(|v| v.category == "public_cdn" && v.element == "script" && !v.has_sri)
        .collect();
    if !cdn_without_sri.is_empty() {
        score -= 5;
        let names: Vec<&str> = cdn_without_sri.iter().map(|v| v.vendor.as_str()).collect();
        findings.push(AuditFinding {
            id: "supply-chain-cdn-missing-sri".to_string(),
            pillar: "supply_chain".to_string(),
            severity: Severity::Medium,
            title_en: "Public CDN scripts loaded without Subresource Integrity (SRI)".to_string(),
            title_ja: "公開CDNスクリプトに SRI (integrity属性) が設定されていません".to_string(),
            detail_en: format!("Public CDN script(s) without integrity hash: {}", names.join(", ")),
            detail_ja: format!("SRIハッシュなしで読み込まれている公開CDN: {}", names.join(", ")),
            action_en: "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to static CDN script tags, or self-host critical libraries."
                .to_string(),
            action_ja: "静的な公開CDNスクリプトには integrity=\"sha384-...\" と crossorigin=\"anonymous\" を付与するか、自社ホストへ切り替えてください。"
                .to_string(),
        });
    }

    if !high_risk_vendor_names.is_empty() {
        if !csp_restricts_scripts {
            score -= 5;
        }
        findings.push(AuditFinding {
            id: "supply-chain-high-risk-js".to_string(),
            pillar: "supply_chain".to_string(),
            severity: if csp_restricts_scripts {
                Severity::Info
            } else {
                Severity::Medium
            },
            title_en: "High-privilege third-party JS vendors detected (tag managers / CX / payment)"
                .to_string(),
            title_ja: "高権限サードパーティJSベンダーを検出（タグマネージャ／CX／決済）"
                .to_string(),
            detail_en: format!("Detected: {}", high_risk_vendor_names.join(", ")),
            detail_ja: format!(
                "検出された高権限ベンダー: {}",
                high_risk_vendor_names.join(", ")
            ),
            action_en: "Maintain a formal vendor inventory, enforce MFA on tag-manager/CX consoles, and isolate checkout/login pages from marketing tags."
                .to_string(),
            action_ja: "決済・ログイン画面ではマーケティングタグやCXツールを外し、タグマネージャ管理画面のMFA徹底と外部委託先台帳の管理を行ってください。"
                .to_string(),
        });
    }

    if unique_hosts.len() >= 10 {
        score -= 5;
        findings.push(AuditFinding {
            id: "supply-chain-sprawl".to_string(),
            pillar: "supply_chain".to_string(),
            severity: Severity::Medium,
            title_en: "Large third-party script footprint (10+ external domains)".to_string(),
            title_ja: "外部ドメイン依存が多数あります（10ドメイン以上）".to_string(),
            detail_en: format!(
                "{} distinct third-party host(s) execute code or frames on the landing page.",
                unique_hosts.len()
            ),
            detail_ja: format!(
                "トップページ上で {} 個の異なる外部ドメインからスクリプト・iframeが読み込まれています。",
                unique_hosts.len()
            ),
            action_en: "Audit and remove unused marketing tags, legacy trackers, and unmaintained vendor embeds."
                .to_string(),
            action_ja: "使われていない計測タグや過去のキャンペーン用外部スクリプトを棚卸し・削除してください。"
                .to_string(),
        });
    }

    let clamped = score.clamp(0, 25) as u8;
    let summary = SupplyChainSummary {
        total_external_scripts,
        external_scripts_with_sri,
        unique_third_party_hosts: unique_hosts.into_iter().collect(),
        recognized_vendors,
        unrecognized_script_hosts: unrecognized_hosts.into_iter().collect(),
    };
    let pillar = PillarScore {
        name: "supply_chain".to_string(),
        score: clamped,
        max: 25,
        skipped: false,
    };
    (summary, pillar)
}
