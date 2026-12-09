use std::collections::BTreeSet;

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;

use crate::model::{AuditFinding, DnsSummary, MailVendorHit, PillarScore, Severity};
use crate::supply_chain::registrable_domain;
use crate::vendors::match_mail_vendor;

pub async fn run_dns_audit(
    host: &str,
    findings: &mut Vec<AuditFinding>,
) -> (DnsSummary, PillarScore) {
    let domain = registrable_domain(host);
    let resolver = TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default());

    let mut spf_records: Vec<String> = Vec::new();
    if let Ok(txt) = resolver.txt_lookup(domain.as_str()).await {
        for rec in txt.iter() {
            let joined: String = rec
                .iter()
                .map(|b| String::from_utf8_lossy(b).to_string())
                .collect();
            if joined.to_ascii_lowercase().starts_with("v=spf1") {
                spf_records.push(joined);
            }
        }
    }
    if spf_records.len() > 1 {
        findings.push(AuditFinding {
            id: "dns-multiple-spf".to_string(),
            pillar: "dns_email".to_string(),
            severity: Severity::High,
            title_en: "Multiple v=spf1 TXT records found (RFC 7208 PermError)".to_string(),
            title_ja: "SPFレコード (v=spf1) が複数存在します（RFC 7208 PermError）".to_string(),
            detail_en: format!(
                "{} publishes {} separate v=spf1 TXT records; receivers must fail SPF with PermError.",
                domain,
                spf_records.len()
            ),
            detail_ja: format!(
                "{} に {} 件の v=spf1 レコードが存在し、受信サーバーで SPF 検証がエラーになります。",
                domain,
                spf_records.len()
            ),
            action_en: "Merge all authorized senders into a single v=spf1 TXT record.".to_string(),
            action_ja: "すべての送信元を1本の v=spf1 TXT レコードに統合してください。".to_string(),
        });
    }
    let spf_record = spf_records.into_iter().next();

    let mut dmarc_record: Option<String> = None;
    let dmarc_name = format!("_dmarc.{}", domain);
    if let Ok(txt) = resolver.txt_lookup(dmarc_name.as_str()).await {
        for rec in txt.iter() {
            let joined: String = rec
                .iter()
                .map(|b| String::from_utf8_lossy(b).to_string())
                .collect();
            if joined.to_ascii_lowercase().starts_with("v=dmarc1") {
                dmarc_record = Some(joined);
                break;
            }
        }
    }

    let mut mx_hosts: Vec<String> = Vec::new();
    if let Ok(mx) = resolver.mx_lookup(domain.as_str()).await {
        for rec in mx.iter() {
            let exch = rec.exchange().to_utf8().trim_end_matches('.').to_string();
            mx_hosts.push(exch);
        }
    }
    mx_hosts.sort();
    mx_hosts.dedup();

    let mut caa_records: Vec<String> = Vec::new();
    if let Ok(caa) = resolver
        .lookup(
            domain.as_str(),
            hickory_resolver::proto::rr::RecordType::CAA,
        )
        .await
    {
        for r in caa.iter() {
            caa_records.push(r.to_string());
        }
    }

    let mta_sts_name = format!("_mta-sts.{}", domain);
    let mta_sts_present = resolver.txt_lookup(mta_sts_name.as_str()).await.is_ok();

    evaluate_dns_records(
        &domain,
        spf_record,
        dmarc_record,
        mx_hosts,
        caa_records,
        mta_sts_present,
        findings,
    )
}

/// Pure, offline-testable evaluator for DNS SPF/DMARC/MX/CAA/MTA-STS records.
pub fn evaluate_dns_records(
    domain: &str,
    spf_record: Option<String>,
    dmarc_record: Option<String>,
    mx_hosts: Vec<String>,
    caa_records: Vec<String>,
    mta_sts_present: bool,
    findings: &mut Vec<AuditFinding>,
) -> (DnsSummary, PillarScore) {
    let mut score: i32 = 25;
    let mut mail_vendors: Vec<MailVendorHit> = Vec::new();
    let mut seen_vendors: BTreeSet<String> = BTreeSet::new();

    // Map MX vendors
    for mx in &mx_hosts {
        if let Some(v) = match_mail_vendor(mx) {
            if seen_vendors.insert(v.name.to_string()) {
                mail_vendors.push(MailVendorHit {
                    vendor: v.name.to_string(),
                    category: v.category.to_string(),
                    source: "MX".to_string(),
                    record: mx.clone(),
                });
            }
        }
    }

    // Analyze SPF
    let (spf_policy, spf_lookups) = match &spf_record {
        None => {
            score -= 10;
            findings.push(AuditFinding {
                id: "dns-missing-spf".to_string(),
                pillar: "dns_email".to_string(),
                severity: Severity::High,
                title_en: "Missing SPF record (domain spoofing risk)".to_string(),
                title_ja: "SPFレコードが未設定です（なりすましメール送信リスク）".to_string(),
                detail_en: format!("No v=spf1 TXT record found for {}.", domain),
                detail_ja: format!("{} に v=spf1 のTXTレコードが見つかりません。", domain),
                action_en: "Publish a strict SPF TXT record authorizing only active mail/marketing vendors and ending with -all or ~all."
                    .to_string(),
                action_ja: "正当な送信元（社内メール・メール配信ベンダー）のみを許可する SPF レコード（末尾 -all または ~all）を設定してください。"
                    .to_string(),
            });
            ("missing".to_string(), 0usize)
        }
        Some(spf) => {
            let lower = spf.to_ascii_lowercase();
            let mut lookups = 0usize;
            for tok in lower.split_whitespace() {
                if tok.starts_with("include:")
                    || tok.starts_with("a:")
                    || tok == "a"
                    || tok.starts_with("mx:")
                    || tok == "mx"
                    || tok.starts_with("ptr")
                    || tok.starts_with("exists:")
                    || tok.starts_with("redirect=")
                {
                    lookups += 1;
                }
                if let Some(inc) = tok.strip_prefix("include:") {
                    if let Some(v) = match_mail_vendor(inc) {
                        if seen_vendors.insert(v.name.to_string()) {
                            mail_vendors.push(MailVendorHit {
                                vendor: v.name.to_string(),
                                category: v.category.to_string(),
                                source: "SPF".to_string(),
                                record: inc.to_string(),
                            });
                        }
                    }
                }
            }

            let policy = if lower.contains("-all") {
                "hardfail (-all)"
            } else if lower.contains("~all") {
                score -= 2;
                "softfail (~all)"
            } else if lower.contains("+all") {
                score -= 10;
                findings.push(AuditFinding {
                    id: "dns-spf-pass-all".to_string(),
                    pillar: "dns_email".to_string(),
                    severity: Severity::Critical,
                    title_en: "SPF allows ANY server (+all)".to_string(),
                    title_ja: "SPFに +all が設定され全世界からのなりすまし送信が許可されています"
                        .to_string(),
                    detail_en: spf.clone(),
                    detail_ja: spf.clone(),
                    action_en: "Replace +all with -all immediately.".to_string(),
                    action_ja: "直ちに +all を -all（または移行期間中は ~all）へ修正してください。"
                        .to_string(),
                });
                "pass-all (+all)"
            } else {
                score -= 5;
                "neutral/weak"
            };

            if lookups > 10 {
                score -= 4;
                findings.push(AuditFinding {
                    id: "dns-spf-lookup-limit".to_string(),
                    pillar: "dns_email".to_string(),
                    severity: Severity::Medium,
                    title_en: "SPF exceeds RFC 7208 10-DNS-lookup limit".to_string(),
                    title_ja: "SPFのDNS参照回数が上限（10回）を超えています".to_string(),
                    detail_en: format!("Estimated {} direct DNS mechanisms in SPF record.", lookups),
                    detail_ja: format!(
                        "SPFレコード内に直接参照が {} 個あり、受信側で PermError になる可能性があります。",
                        lookups
                    ),
                    action_en: "Remove decommissioned mail/marketing vendors from SPF or flatten includes."
                        .to_string(),
                    action_ja: "解約済みメール配信ベンダーの include を削除し、参照数を10回以内に収めてください。"
                        .to_string(),
                });
            }

            (policy.to_string(), lookups)
        }
    };

    // Analyze DMARC
    let dmarc_policy = match &dmarc_record {
        None => {
            score -= 10;
            findings.push(AuditFinding {
                id: "dns-missing-dmarc".to_string(),
                pillar: "dns_email".to_string(),
                severity: Severity::High,
                title_en: "Missing DMARC record (phishing & brand-spoofing exposure)".to_string(),
                title_ja: "DMARCレコードが未設定です（フィッシング・なりすまし被害リスク）"
                    .to_string(),
                detail_en: format!("No v=DMARC1 record found at _dmarc.{}.", domain),
                detail_ja: format!("_dmarc.{} に DMARC レコードが見つかりません。", domain),
                action_en: "Publish _dmarc TXT starting with v=DMARC1; p=none; rua=mailto:... then advance to p=quarantine or p=reject (aligned with METI/NISC/Google/Yahoo sender rules)."
                    .to_string(),
                action_ja: "_dmarc に DMARC レコードを設定し、レポート監視（p=none）を経て p=quarantine / p=reject へ引き上げてください（経産省・Google/Yahoo送信者ガイドライン準拠）。"
                    .to_string(),
            });
            "missing".to_string()
        }
        Some(dmarc) => {
            let lower = dmarc.to_ascii_lowercase();
            if lower.contains("p=reject") {
                "reject".to_string()
            } else if lower.contains("p=quarantine") {
                score -= 2;
                "quarantine".to_string()
            } else if lower.contains("p=none") {
                score -= 5;
                findings.push(AuditFinding {
                    id: "dns-dmarc-none".to_string(),
                    pillar: "dns_email".to_string(),
                    severity: Severity::Medium,
                    title_en: "DMARC policy is monitor-only (p=none)".to_string(),
                    title_ja: "DMARCポリシーが監視のみ (p=none) の状態です".to_string(),
                    detail_en: dmarc.clone(),
                    detail_ja: dmarc.clone(),
                    action_en: "After verifying DKIM/SPF alignment for all legitimate vendors, enforce p=quarantine or p=reject."
                        .to_string(),
                    action_ja: "正当な送信ベンダーのDKIM/SPF整合性を確認後、p=quarantine または p=reject へ強化してください。"
                        .to_string(),
                });
                "none (monitor-only)".to_string()
            } else {
                score -= 6;
                "unknown".to_string()
            }
        }
    };

    if caa_records.is_empty() {
        score -= 2;
        findings.push(AuditFinding {
            id: "dns-missing-caa".to_string(),
            pillar: "dns_email".to_string(),
            severity: Severity::Low,
            title_en: "No DNS CAA record restricting TLS certificate authorities".to_string(),
            title_ja: "証明書発行局を制限する CAA レコードが未設定です".to_string(),
            detail_en: format!("No CAA records found for {}.", domain),
            detail_ja: format!("{} に CAA レコードが設定されていません。", domain),
            action_en: "Add CAA records permitting only the CAs you actually use (e.g., letsencrypt.org, pki.goog)."
                .to_string(),
            action_ja: "実際に利用している認証局のみを許可する CAA レコードを設定してください。"
                .to_string(),
        });
    }

    if !mta_sts_present {
        score -= 1;
    }

    let summary = DnsSummary {
        domain: domain.to_string(),
        spf_record,
        spf_policy,
        spf_estimated_lookups: spf_lookups,
        dmarc_record,
        dmarc_policy,
        mx_hosts,
        caa_records,
        mta_sts_present,
        mail_vendors,
    };
    let pillar = PillarScore {
        name: "dns_email".to_string(),
        score: score.clamp(0, 25) as u8,
        max: 25,
        skipped: false,
    };
    (summary, pillar)
}
