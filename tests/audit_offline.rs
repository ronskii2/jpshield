use jpshield::dns_audit::evaluate_dns_records;
use jpshield::harden::{build_harden_plan, ServerTarget};
use jpshield::model::{AuditFinding, AuditReport, TlsSummary};
use jpshield::supply_chain::{analyze_supply_chain, registrable_domain};
use jpshield::web_audit::{analyze_web_hygiene, parse_hsts_max_age};
use reqwest::header::{HeaderMap, HeaderValue};
use url::Url;

#[test]
fn test_japanese_registrable_domains() {
    assert_eq!(registrable_domain("shop.example.co.jp"), "example.co.jp");
    assert_eq!(registrable_domain("www.city.osaka.lg.jp"), "osaka.lg.jp");
    assert_eq!(registrable_domain("cdn.x-mathai.com"), "x-mathai.com");
}

#[test]
fn test_vulnerable_eccube_and_karte_supply_chain() {
    let mut headers = HeaderMap::new();
    headers.insert("server", HeaderValue::from_static("Apache/2.4.58"));
    headers.insert("x-powered-by", HeaderValue::from_static("PHP/8.1.27"));
    headers.append(
        "set-cookie",
        HeaderValue::from_static("eccube=abc123; path=/"),
    );

    let html = r#"
    <!doctype html>
    <html>
      <head>
        <meta name="generator" content="EC-CUBE 4.2">
        <script src="https://cdn-blocks.karte.io/12345/builder.js"></script>
        <script src="https://www.googletagmanager.com/gtm.js?id=GTM-XXXX"></script>
        <script src="https://js.pay.jp/v2/pay.js"></script>
        <script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"></script>
        <script src="/html/template/default/assets/js/app.js"></script>
      </head>
      <body>shop</body>
    </html>
    "#;

    let mut findings: Vec<AuditFinding> = Vec::new();
    let (web, web_pillar) = analyze_web_hygiene(
        "https://shop.example.co.jp/",
        200,
        &headers,
        html,
        &mut findings,
    );
    assert!(web.detected_stack.contains(&"EC-CUBE".to_string()));
    assert!(web.detected_stack.contains(&"PHP".to_string()));
    assert!(!web.csp_present);
    assert!(!web.insecure_cookies.is_empty());
    assert!(web_pillar.score < 10);

    let url = Url::parse("https://shop.example.co.jp/").unwrap();
    let (sc, sc_pillar) =
        analyze_supply_chain(&url, html, web.csp_restricts_scripts, &mut findings);
    assert_eq!(sc.total_external_scripts, 4);
    assert_eq!(sc.external_scripts_with_sri, 0);
    let vendor_names: Vec<&str> = sc
        .recognized_vendors
        .iter()
        .map(|v| v.vendor.as_str())
        .collect();
    assert!(vendor_names.contains(&"Plaid KARTE"));
    assert!(vendor_names.contains(&"Google Tag Manager"));
    assert!(vendor_names.contains(&"PAY.JP"));
    assert!(vendor_names.contains(&"jsDelivr CDN"));
    assert!(sc_pillar.score <= 10);
    assert!(findings
        .iter()
        .any(|f| f.id == "supply-chain-no-csp-script-src"));
    assert!(findings
        .iter()
        .any(|f| f.id == "supply-chain-cdn-missing-sri"));
    assert!(findings.iter().any(|f| f.id == "web-version-disclosure"));
    assert!(findings.iter().any(|f| f.id == "web-insecure-cookies"));
}

#[test]
fn test_hardened_site_scores_full_marks() {
    let mut headers = HeaderMap::new();
    headers.insert("server", HeaderValue::from_static("cloudflare"));
    headers.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'self'; script-src 'self'; frame-ancestors 'self'"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "referrer-policy",
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("geolocation=()"),
    );
    headers.append(
        "set-cookie",
        HeaderValue::from_static("session_id=xyz; Path=/; Secure; HttpOnly; SameSite=Lax"),
    );

    let html = r#"
    <html><head>
      <script src="https://cdn.jsdelivr.net/npm/app.js" integrity="sha384-abc123" crossorigin="anonymous"></script>
    </head><body>ok</body></html>
    "#;

    let mut findings = Vec::new();
    let (web, web_pillar) = analyze_web_hygiene(
        "https://secure.example.jp/",
        200,
        &headers,
        html,
        &mut findings,
    );
    assert_eq!(web_pillar.score, 25);
    assert!(web.csp_restricts_scripts);

    let url = Url::parse("https://secure.example.jp/").unwrap();
    let (sc, sc_pillar) =
        analyze_supply_chain(&url, html, web.csp_restricts_scripts, &mut findings);
    assert_eq!(sc.external_scripts_with_sri, 1);
    assert_eq!(sc_pillar.score, 25);
    assert!(
        findings.is_empty(),
        "expected 0 findings, got {:?}",
        findings
    );
}

#[test]
fn test_dns_japanese_mail_contractors_and_policies() {
    let mut findings = Vec::new();
    let (dns, pillar) = evaluate_dns_records(
        "corp.example.co.jp",
        Some(
            "v=spf1 include:_spf.google.com include:spf.arara.com include:sendgrid.net ~all"
                .to_string(),
        ),
        Some("v=DMARC1; p=none; rua=mailto:dmarc@corp.example.co.jp".to_string()),
        vec!["aspmx.l.google.com".to_string()],
        vec![],
        false,
        &mut findings,
    );
    assert_eq!(dns.spf_estimated_lookups, 3);
    assert_eq!(dns.dmarc_policy, "none (monitor-only)");
    let names: Vec<&str> = dns.mail_vendors.iter().map(|v| v.vendor.as_str()).collect();
    assert!(names.contains(&"Arara / repica (アララ メール配信)"));
    assert!(names.contains(&"SendGrid (Twilio)"));
    assert!(names.contains(&"Google Workspace"));
    assert!(findings.iter().any(|f| f.id == "dns-dmarc-none"));
    assert!(pillar.score < 20);

    let mut clean_findings = Vec::new();
    let (_dns2, pillar2) = evaluate_dns_records(
        "strict.example.jp",
        Some("v=spf1 include:_spf.google.com -all".to_string()),
        Some("v=DMARC1; p=reject; rua=mailto:dmarc@strict.example.jp".to_string()),
        vec!["aspmx.l.google.com".to_string()],
        vec!["0 issue \"letsencrypt.org\"".to_string()],
        true,
        &mut clean_findings,
    );
    assert_eq!(pillar2.score, 25);
    assert!(clean_findings.is_empty());
}

#[test]
fn test_harden_generates_tailored_configs_and_ringi_memo() {
    let mut headers = HeaderMap::new();
    headers.insert("server", HeaderValue::from_static("Apache/2.4.58"));
    headers.insert("x-powered-by", HeaderValue::from_static("PHP/8.1.27"));
    headers.append(
        "set-cookie",
        HeaderValue::from_static("eccube=abc123; path=/"),
    );

    let html = r#"
    <html><head>
      <script src="https://cdn-blocks.karte.io/12345/builder.js"></script>
      <script src="https://js.pay.jp/v2/pay.js"></script>
    </head><body>ok</body></html>
    "#;

    let mut findings = Vec::new();
    let (web, web_p) = analyze_web_hygiene(
        "https://shop.example.co.jp/",
        200,
        &headers,
        html,
        &mut findings,
    );
    let url = Url::parse("https://shop.example.co.jp/").unwrap();
    let (sc, sc_p) = analyze_supply_chain(&url, html, web.csp_restricts_scripts, &mut findings);
    let (dns, dns_p) = evaluate_dns_records(
        "example.co.jp",
        Some("v=spf1 include:spf.arara.com ~all".to_string()),
        None,
        vec![],
        vec![],
        false,
        &mut findings,
    );

    let report = AuditReport {
        tool: "jpshield".to_string(),
        version: "0.2.0".to_string(),
        target: "https://shop.example.co.jp/".to_string(),
        passive_only: true,
        score: 38,
        max_score: 100,
        grade: "F".to_string(),
        elapsed_ms: 120,
        pillars: vec![sc_p, dns_p, web_p],
        web: Some(web),
        supply_chain: Some(sc),
        dns: Some(dns),
        tls: Some(TlsSummary {
            host: "shop.example.co.jp".to_string(),
            port: 443,
            connected: true,
            protocol_version: Some("TLSv1_3".to_string()),
            cipher_suite: None,
            key_exchange_group: Some("X25519".to_string()),
            pq_x25519mlkem768: false,
            cert_subject: None,
            cert_issuer: None,
            cert_days_remaining: Some(60),
            http_redirects_to_https: Some(true),
            error: None,
        }),
        findings,
    };

    let nginx = build_harden_plan(&report, ServerTarget::Nginx, vec![], true);
    assert!(nginx.projected_score > nginx.current_score + 20);
    assert!(nginx
        .csp_report_only
        .contains("https://cdn-blocks.karte.io"));
    assert!(nginx.csp_report_only.contains("https://js.pay.jp"));
    assert!(nginx.server_config.contains("X25519MLKEM768:X25519"));
    assert!(nginx
        .server_config
        .contains("Content-Security-Policy-Report-Only"));
    assert!(nginx
        .dns_recommendations
        .iter()
        .any(|r| r.contains("_dmarc.example.co.jp")));
    let ringi = nginx.ringi_memo_ja.expect("ringi memo should be present");
    assert!(ringi.contains("社内提案・稟議メモ"));
    assert!(ringi.contains("Plaid KARTE"));
    assert!(ringi.contains("Arara / repica"));

    let cf = build_harden_plan(&report, ServerTarget::CloudflareWorker, vec![], false);
    assert!(cf.server_config.contains("export default"));
    assert!(cf.server_config.contains("https://js.pay.jp"));

    let apache = build_harden_plan(&report, ServerTarget::Apache, vec![], false);
    assert!(apache.server_config.contains("mod_headers.c"));

    let caddy = build_harden_plan(&report, ServerTarget::Caddy, vec![], false);
    assert!(caddy.server_config.contains("-X-Powered-By"));
}

#[test]
fn test_no_false_positives_on_prose_jsonld_and_hsts_zero() {
    let mut headers = HeaderMap::new();
    headers.insert("server", HeaderValue::from_static("Apache"));
    headers.insert(
        "strict-transport-security",
        HeaderValue::from_static("max-age=0; includeSubDomains"),
    );

    // Prose mentioning competitor names + JSON-LD linking to facebook.com/rakuten.co.jp
    let html = r#"
    <!doctype html>
    <html>
      <head>
        <script type="application/ld+json">
        {"@context":"https://schema.org","sameAs":["https://www.facebook.com/example","https://www.rakuten.co.jp/example"]}
        </script>
      </head>
      <body>
        <p>EC-CUBE、ColorMe、MakeShop、futureshop、Cybozu kintone、Movable Type との比較ページです。</p>
        <a href="https://www.sakura.ne.jp/">リンク</a>
      </body>
    </html>
    "#;

    let mut findings = Vec::new();
    let (web, _) = analyze_web_hygiene(
        "https://compare.example.co.jp/",
        200,
        &headers,
        html,
        &mut findings,
    );
    // Only Apache header should be detected — NONE of the prose competitor names!
    assert_eq!(web.detected_stack, vec!["Apache".to_string()]);
    assert_eq!(parse_hsts_max_age(web.hsts.as_deref()), Some(0));

    let url = Url::parse("https://compare.example.co.jp/").unwrap();
    let (sc, sc_p) = analyze_supply_chain(&url, html, web.csp_restricts_scripts, &mut findings);
    assert_eq!(sc.total_external_scripts, 0);
    assert!(
        sc.recognized_vendors.is_empty(),
        "JSON-LD social links must not trigger JS vendors: {:?}",
        sc.recognized_vendors
    );
    assert_eq!(sc_p.score, 25);
}
