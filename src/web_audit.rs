use std::collections::BTreeSet;

use regex::Regex;
use reqwest::header::HeaderMap;

use crate::model::{AuditFinding, PillarScore, Severity, WebSummary};

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Strictly passive Japanese stack fingerprinting from normal GET / response headers, cookies, and HTML.
pub fn fingerprint_japanese_stack(headers: &HeaderMap, html: &str) -> Vec<String> {
    let mut stack: BTreeSet<String> = BTreeSet::new();
    let html_lower = html.to_ascii_lowercase();
    let server = header_str(headers, "server")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let powered_by = header_str(headers, "x-powered-by")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let cookies: String = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join("; ")
        .to_ascii_lowercase();

    // Japanese CMS / E-Commerce / SaaS platforms
    if cookies.contains("eccube=")
        || html_lower.contains("/html/template/")
        || html_lower.contains("ec-cube")
        || html_lower.contains("eccube")
    {
        stack.insert("EC-CUBE".to_string());
    }
    if html_lower.contains("wp-content/") || html_lower.contains("wp-includes/") {
        stack.insert("WordPress".to_string());
    }
    if html_lower.contains("usc-e-shop")
        || html_lower.contains("usces")
        || cookies.contains("usces_cookie")
    {
        stack.insert("Welcart (WordPress EC)".to_string());
    }
    if html_lower.contains("movable type")
        || header_str(headers, "x-generator")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("movable type")
    {
        stack.insert("Movable Type".to_string());
    }
    if html_lower.contains("basercms") {
        stack.insert("baserCMS".to_string());
    }
    if html_lower.contains("cybozu") || html_lower.contains("kintone") {
        stack.insert("Cybozu / kintone".to_string());
    }
    if html_lower.contains("studio.site")
        || html_lower.contains("storage.googleapis.com/studio-design-asset")
        || html_lower.contains("__nuxt") && html_lower.contains("studio")
    {
        stack.insert("STUDIO".to_string());
    }
    if html_lower.contains("cdn.shopify.com") || header_str(headers, "x-shopid").is_some() {
        stack.insert("Shopify".to_string());
    }
    if html_lower.contains("thebase.in") || html_lower.contains("baseec-img") {
        stack.insert("BASE (ベイス)".to_string());
    }
    if html_lower.contains("makeshop.jp") || html_lower.contains("makeshop") {
        stack.insert("MakeShop".to_string());
    }
    if html_lower.contains("shop-pro.jp") || html_lower.contains("colorme") {
        stack.insert("ColorMe Shop".to_string());
    }
    if html_lower.contains("futureshop") || html_lower.contains("fs2cdn") {
        stack.insert("futureshop".to_string());
    }

    // Hosting / CDN infrastructure
    if server.contains("cloudflare") || header_str(headers, "cf-ray").is_some() {
        stack.insert("Cloudflare".to_string());
    }
    if header_str(headers, "x-amz-cf-id").is_some() || server.contains("cloudfront") {
        stack.insert("AWS CloudFront".to_string());
    }
    if header_str(headers, "x-served-by")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .contains("cache-")
        || header_str(headers, "fastly-restarts").is_some()
    {
        stack.insert("Fastly".to_string());
    }
    if server.contains("sakura") || html_lower.contains("sakura.ne.jp") {
        stack.insert("Sakura Internet".to_string());
    }
    if server.contains("xserver") {
        stack.insert("Xserver".to_string());
    }
    if server.contains("nginx") {
        stack.insert("Nginx".to_string());
    } else if server.contains("apache") {
        stack.insert("Apache".to_string());
    } else if server.contains("caddy") {
        stack.insert("Caddy".to_string());
    }
    if powered_by.contains("php") {
        stack.insert("PHP".to_string());
    } else if powered_by.contains("next.js") {
        stack.insert("Next.js".to_string());
    }

    stack.into_iter().collect()
}

pub fn analyze_web_hygiene(
    final_url: &str,
    status_code: u16,
    headers: &HeaderMap,
    html: &str,
    findings: &mut Vec<AuditFinding>,
) -> (WebSummary, PillarScore) {
    let mut score: i32 = 25;

    let detected_stack = fingerprint_japanese_stack(headers, html);
    let server_header = header_str(headers, "server");
    let powered_by_header = header_str(headers, "x-powered-by");
    let hsts = header_str(headers, "strict-transport-security");
    let csp = header_str(headers, "content-security-policy");
    let x_cto = header_str(headers, "x-content-type-options");
    let x_fo = header_str(headers, "x-frame-options");
    let referrer_policy = header_str(headers, "referrer-policy");
    let permissions_policy_present = header_str(headers, "permissions-policy").is_some();

    let csp_present = csp.is_some();
    let csp_lower = csp.as_deref().unwrap_or("").to_ascii_lowercase();
    let csp_restricts_scripts = csp_present
        && (csp_lower.contains("script-src") || csp_lower.contains("default-src"))
        && !csp_lower.contains("script-src *")
        && !csp_lower.contains("script-src 'unsafe-inline' *");

    let frame_protection = if csp_lower.contains("frame-ancestors") {
        Some("CSP frame-ancestors".to_string())
    } else {
        x_fo.clone()
    };

    if !csp_present {
        score -= 6;
        findings.push(AuditFinding {
            id: "web-missing-csp".to_string(),
            pillar: "web_hygiene".to_string(),
            severity: Severity::Medium,
            title_en: "Missing Content-Security-Policy (CSP) header".to_string(),
            title_ja: "Content-Security-Policy (CSP) ヘッダーが未設定です".to_string(),
            detail_en: "No CSP header returned on landing page.".to_string(),
            detail_ja: "トップページに CSP ヘッダーが設定されていません。".to_string(),
            action_en: "Configure Content-Security-Policy to limit script execution, framing, and form submission targets."
                .to_string(),
            action_ja: "XSSや改ざんスクリプトによるカード情報抜き取り（Magecart等）を防ぐため、CSPを導入してください。"
                .to_string(),
        });
    }

    if x_cto
        .as_deref()
        .map(|v| !v.eq_ignore_ascii_case("nosniff"))
        .unwrap_or(true)
    {
        score -= 3;
        findings.push(AuditFinding {
            id: "web-missing-nosniff".to_string(),
            pillar: "web_hygiene".to_string(),
            severity: Severity::Low,
            title_en: "Missing X-Content-Type-Options: nosniff".to_string(),
            title_ja: "X-Content-Type-Options: nosniff が未設定です".to_string(),
            detail_en: "MIME-type sniffing is not explicitly disabled.".to_string(),
            detail_ja: "ブラウザのMIMEスニッフィングが無効化されていません。".to_string(),
            action_en: "Add header `X-Content-Type-Options: nosniff`.".to_string(),
            action_ja:
                "レスポンスヘッダーに `X-Content-Type-Options: nosniff` を追加してください。"
                    .to_string(),
        });
    }

    if frame_protection.is_none() {
        score -= 4;
        findings.push(AuditFinding {
            id: "web-missing-frame-protection".to_string(),
            pillar: "web_hygiene".to_string(),
            severity: Severity::Low,
            title_en: "Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)"
                .to_string(),
            title_ja: "クリックジャッキング対策 (X-Frame-Options / frame-ancestors) が未設定です"
                .to_string(),
            detail_en: "Neither X-Frame-Options nor CSP frame-ancestors was present.".to_string(),
            detail_ja: "X-Frame-Options と CSP frame-ancestors のどちらも設定されていません。"
                .to_string(),
            action_en: "Set `X-Frame-Options: SAMEORIGIN` or CSP `frame-ancestors 'self'`."
                .to_string(),
            action_ja: "`X-Frame-Options: SAMEORIGIN` または CSP `frame-ancestors 'self'` を設定してください。"
                .to_string(),
        });
    }

    if referrer_policy.is_none() {
        score -= 2;
    }
    if !permissions_policy_present {
        score -= 1;
    }

    // Check version disclosure in Server / X-Powered-By
    let version_re = Regex::new(r"\d+\.\d+").unwrap();
    let mut leaked_versions = Vec::new();
    if let Some(ref s) = server_header {
        if version_re.is_match(s) {
            leaked_versions.push(format!("Server: {}", s));
        }
    }
    if let Some(ref p) = powered_by_header {
        if version_re.is_match(p) {
            leaked_versions.push(format!("X-Powered-By: {}", p));
        }
    }
    if !leaked_versions.is_empty() {
        score -= 3;
        findings.push(AuditFinding {
            id: "web-version-disclosure".to_string(),
            pillar: "web_hygiene".to_string(),
            severity: Severity::Low,
            title_en: "Server / runtime version numbers exposed in HTTP headers".to_string(),
            title_ja: "HTTPヘッダーにサーバー／ランタイムのバージョン番号が露出しています"
                .to_string(),
            detail_en: leaked_versions.join(", "),
            detail_ja: leaked_versions.join(", "),
            action_en: "Disable version banners (e.g., `server_tokens off;` in Nginx, `expose_php = Off` in PHP)."
                .to_string(),
            action_ja: "バージョン表記を非表示にしてください（Nginx: `server_tokens off;`, PHP: `expose_php = Off`）。"
                .to_string(),
        });
    }

    // Inspect Set-Cookie flags
    let mut insecure_cookies = Vec::new();
    for val in headers.get_all("set-cookie") {
        if let Ok(raw) = val.to_str() {
            let name = raw.split('=').next().unwrap_or("cookie").trim();
            let lower = raw.to_ascii_lowercase();
            let mut missing = Vec::new();
            if final_url.starts_with("https://") && !lower.contains("secure") {
                missing.push("Secure");
            }
            if (name.to_ascii_lowercase().contains("sess")
                || name.to_ascii_lowercase().contains("eccube")
                || name.to_ascii_lowercase().contains("token"))
                && !lower.contains("httponly")
            {
                missing.push("HttpOnly");
            }
            if !lower.contains("samesite=") {
                missing.push("SameSite");
            }
            if !missing.is_empty() {
                insecure_cookies.push(format!("{} (missing: {})", name, missing.join(", ")));
            }
        }
    }
    if !insecure_cookies.is_empty() {
        score -= 4;
        findings.push(AuditFinding {
            id: "web-insecure-cookies".to_string(),
            pillar: "web_hygiene".to_string(),
            severity: Severity::Medium,
            title_en: "Cookies missing Secure / HttpOnly / SameSite attributes".to_string(),
            title_ja: "Cookieに Secure / HttpOnly / SameSite 属性が不足しています".to_string(),
            detail_en: insecure_cookies.join("; "),
            detail_ja: insecure_cookies.join("; "),
            action_en: "Enforce Secure, HttpOnly (for session cookies), and SameSite=Lax/Strict on all cookies."
                .to_string(),
            action_ja: "セッションCookieに Secure・HttpOnly・SameSite=Lax/Strict を設定してください。"
                .to_string(),
        });
    }

    // Specific Japanese legacy/EC stack advisory (informational)
    if detected_stack.iter().any(|s| {
        matches!(
            s.as_str(),
            "EC-CUBE" | "Welcart (WordPress EC)" | "Movable Type" | "baserCMS"
        )
    }) {
        findings.push(AuditFinding {
            id: "web-jp-stack-patch-advisory".to_string(),
            pillar: "web_hygiene".to_string(),
            severity: Severity::Info,
            title_en: "High-value Japanese CMS/EC platform fingerprinted passively".to_string(),
            title_ja: "国内主要CMS／ECプラットフォームをパッシブ検出しました".to_string(),
            detail_en: format!("Detected stack: {}", detected_stack.join(", ")),
            detail_ja: format!("検出スタック: {}", detected_stack.join(", ")),
            action_en: "Verify the platform and all plugins are on the latest security release, restrict admin panels by IP/MFA, and subscribe to JVN / IPA advisories."
                .to_string(),
            action_ja: "本体・プラグインが最新セキュリティ版か確認し、管理画面のIP制限・MFA徹底、および JVN / IPA の脆弱性情報を定期確認してください。"
                .to_string(),
        });
    }

    let summary = WebSummary {
        final_url: final_url.to_string(),
        status_code,
        detected_stack,
        server_header,
        powered_by_header,
        hsts,
        csp_present,
        csp_restricts_scripts,
        x_content_type_options: x_cto,
        frame_protection,
        referrer_policy,
        permissions_policy_present,
        insecure_cookies,
    };
    let pillar = PillarScore {
        name: "web_hygiene".to_string(),
        score: score.clamp(0, 25) as u8,
        max: 25,
        skipped: false,
    };
    (summary, pillar)
}
