use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

use crate::model::{AuditFinding, PillarScore, Severity, TlsSummary};

pub async fn run_tls_audit(
    host: &str,
    port: u16,
    http_redirects_to_https: Option<bool>,
    hsts_present: bool,
    timeout_secs: u64,
    findings: &mut Vec<AuditFinding>,
) -> (TlsSummary, PillarScore) {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    // Build aws-lc-rs provider prioritizing hybrid Post-Quantum X25519MLKEM768 first.
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ];

    let config = match ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b.with_root_certificates(roots).with_no_client_auth(),
        Err(e) => {
            return tls_failure(
                host,
                port,
                http_redirects_to_https,
                format!("rustls config error: {}", e),
                findings,
            );
        }
    };

    let server_name = match ServerName::try_from(host.to_string()) {
        Ok(sn) => sn,
        Err(e) => {
            return tls_failure(
                host,
                port,
                http_redirects_to_https,
                format!("invalid server name: {}", e),
                findings,
            );
        }
    };

    let addr = format!("{}:{}", host, port);
    let dur = Duration::from_secs(timeout_secs);

    let tcp = match timeout(dur, TcpStream::connect(&addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return tls_failure(
                host,
                port,
                http_redirects_to_https,
                format!("TCP connect failed: {}", e),
                findings,
            );
        }
        Err(_) => {
            return tls_failure(
                host,
                port,
                http_redirects_to_https,
                "TCP connect timed out".to_string(),
                findings,
            );
        }
    };

    let connector = TlsConnector::from(Arc::new(config));
    let tls_stream = match timeout(dur, connector.connect(server_name, tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return tls_failure(
                host,
                port,
                http_redirects_to_https,
                format!("TLS handshake failed: {}", e),
                findings,
            );
        }
        Err(_) => {
            return tls_failure(
                host,
                port,
                http_redirects_to_https,
                "TLS handshake timed out".to_string(),
                findings,
            );
        }
    };

    let (_, conn) = tls_stream.get_ref();
    let protocol_version = conn.protocol_version().map(|v| format!("{:?}", v));
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()));
    let kx_group = conn.negotiated_key_exchange_group();
    let key_exchange_group = kx_group.map(|g| format!("{:?}", g.name()));
    let pq_x25519mlkem768 = kx_group
        .map(|g| g.name() == NamedGroup::X25519MLKEM768)
        .unwrap_or(false);

    let mut cert_subject = None;
    let mut cert_issuer = None;
    let mut cert_days_remaining = None;

    if let Some(certs) = conn.peer_certificates() {
        if let Some(leaf) = certs.first() {
            if let Ok((_, parsed)) = X509Certificate::from_der(leaf.as_ref()) {
                cert_subject = Some(parsed.subject().to_string());
                cert_issuer = Some(parsed.issuer().to_string());
                let not_after = parsed.validity().not_after.timestamp();
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                cert_days_remaining = Some((not_after - now) / 86_400);
            }
        }
    }

    let mut score: i32 = 25;

    let is_tls13 = protocol_version
        .as_deref()
        .map(|v| v.contains("TLSv1_3"))
        .unwrap_or(false);
    if !is_tls13 {
        score -= 6;
        findings.push(AuditFinding {
            id: "tls-no-tls13".to_string(),
            pillar: "tls_transport".to_string(),
            severity: Severity::Medium,
            title_en: "TLS 1.3 not negotiated".to_string(),
            title_ja: "TLS 1.3 がネゴシエートされていません".to_string(),
            detail_en: format!(
                "Negotiated protocol: {}",
                protocol_version.as_deref().unwrap_or("unknown")
            ),
            detail_ja: format!(
                "ネゴシエートされたプロトコル: {}",
                protocol_version.as_deref().unwrap_or("不明")
            ),
            action_en:
                "Enable TLS 1.3 on your web server / CDN (Nginx, OpenSSL 3.5+, Cloudflare, ALB)."
                    .to_string(),
            action_ja: "Webサーバー／CDNで TLS 1.3 を有効化してください。".to_string(),
        });
    }

    if !pq_x25519mlkem768 {
        score -= 4;
        findings.push(AuditFinding {
            id: "tls-no-pq-mlkem768".to_string(),
            pillar: "tls_transport".to_string(),
            severity: Severity::Low,
            title_en: "Hybrid Post-Quantum TLS (X25519MLKEM768) not enabled".to_string(),
            title_ja: "ハイブリッド耐量子TLS (X25519MLKEM768) に未対応です".to_string(),
            detail_en: format!(
                "Negotiated key exchange: {} (classical only; vulnerable to Harvest-Now-Decrypt-Later).",
                key_exchange_group.as_deref().unwrap_or("unknown")
            ),
            detail_ja: format!(
                "鍵交換グループ: {}（古典暗号のみ。将来の量子計算機によるHNDL解読への備えとして移行推奨）。",
                key_exchange_group.as_deref().unwrap_or("不明")
            ),
            action_en: "Upgrade TLS terminator to OpenSSL 3.5+ / BoringSSL / AWS-LC / Cloudflare and enable X25519MLKEM768 (e.g., nginx: ssl_ecdh_curve X25519MLKEM768:X25519;)."
                .to_string(),
            action_ja: "OpenSSL 3.5+ ベースの Nginx（ssl_ecdh_curve X25519MLKEM768:X25519;）または耐量子TLS対応CDNへ移行してください。"
                .to_string(),
        });
    }

    if let Some(days) = cert_days_remaining {
        if days < 14 {
            score -= 8;
            findings.push(AuditFinding {
                id: "tls-cert-expiring-soon".to_string(),
                pillar: "tls_transport".to_string(),
                severity: Severity::High,
                title_en: "TLS certificate expires in under 14 days".to_string(),
                title_ja: "TLS証明書の有効期限が14日未満です".to_string(),
                detail_en: format!("{} day(s) remaining.", days),
                detail_ja: format!("残り {} 日で失効します。", days),
                action_en:
                    "Renew the TLS certificate immediately and verify automated ACME/renewal jobs."
                        .to_string(),
                action_ja: "直ちに証明書を更新し、自動更新ジョブの稼働を確認してください。"
                    .to_string(),
            });
        } else if days < 30 {
            score -= 3;
            findings.push(AuditFinding {
                id: "tls-cert-expiring-30d".to_string(),
                pillar: "tls_transport".to_string(),
                severity: Severity::Low,
                title_en: "TLS certificate expires within 30 days".to_string(),
                title_ja: "TLS証明書の有効期限が30日未満です".to_string(),
                detail_en: format!("{} day(s) remaining.", days),
                detail_ja: format!("残り {} 日。", days),
                action_en: "Verify certificate auto-renewal is healthy.".to_string(),
                action_ja: "証明書の自動更新設定が正常か確認してください。".to_string(),
            });
        }
    }

    if matches!(http_redirects_to_https, Some(false)) {
        score -= 5;
        findings.push(AuditFinding {
            id: "tls-no-http-redirect".to_string(),
            pillar: "tls_transport".to_string(),
            severity: Severity::Medium,
            title_en: "Plain HTTP (port 80) does not redirect to HTTPS".to_string(),
            title_ja: "HTTP (80番ポート) から HTTPS へリダイレクトされていません".to_string(),
            detail_en: format!(
                "http://{} did not return a 301/308 redirect to https://.",
                host
            ),
            detail_ja: format!(
                "http://{} が https:// へのリダイレクトを返しませんでした。",
                host
            ),
            action_en: "Configure an unconditional 301/308 redirect from HTTP to HTTPS."
                .to_string(),
            action_ja: "HTTPからHTTPSへの常時リダイレクト（301/308）を設定してください。"
                .to_string(),
        });
    }

    if !hsts_present {
        score -= 4;
        findings.push(AuditFinding {
            id: "tls-missing-hsts".to_string(),
            pillar: "tls_transport".to_string(),
            severity: Severity::Medium,
            title_en: "Missing Strict-Transport-Security (HSTS) header".to_string(),
            title_ja: "Strict-Transport-Security (HSTS) ヘッダーが未設定です".to_string(),
            detail_en: "Browsers can be downgraded to plain HTTP on first visit.".to_string(),
            detail_ja: "初回アクセス時の中間者攻撃（SSLストリップ）を防げません。".to_string(),
            action_en: "Send Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS."
                .to_string(),
            action_ja: "HTTPSレスポンスに Strict-Transport-Security: max-age=31536000; includeSubDomains を付与してください。"
                .to_string(),
        });
    }

    let summary = TlsSummary {
        host: host.to_string(),
        port,
        connected: true,
        protocol_version,
        cipher_suite,
        key_exchange_group,
        pq_x25519mlkem768,
        cert_subject,
        cert_issuer,
        cert_days_remaining,
        http_redirects_to_https,
        error: None,
    };
    let pillar = PillarScore {
        name: "tls_transport".to_string(),
        score: score.clamp(0, 25) as u8,
        max: 25,
        skipped: false,
    };
    (summary, pillar)
}

fn tls_failure(
    host: &str,
    port: u16,
    http_redirects_to_https: Option<bool>,
    err: String,
    findings: &mut Vec<AuditFinding>,
) -> (TlsSummary, PillarScore) {
    findings.push(AuditFinding {
        id: "tls-connection-failed".to_string(),
        pillar: "tls_transport".to_string(),
        severity: Severity::Critical,
        title_en: "HTTPS/TLS handshake failed".to_string(),
        title_ja: "HTTPS/TLS ハンドシェイクに失敗しました".to_string(),
        detail_en: err.clone(),
        detail_ja: err.clone(),
        action_en:
            "Verify port 443 reachability, valid certificate chain, and TLS 1.2/1.3 configuration."
                .to_string(),
        action_ja: "443番ポートの疎通、証明書チェーン、TLS設定を確認してください。".to_string(),
    });
    let summary = TlsSummary {
        host: host.to_string(),
        port,
        connected: false,
        protocol_version: None,
        cipher_suite: None,
        key_exchange_group: None,
        pq_x25519mlkem768: false,
        cert_subject: None,
        cert_issuer: None,
        cert_days_remaining: None,
        http_redirects_to_https,
        error: Some(err),
    };
    let pillar = PillarScore {
        name: "tls_transport".to_string(),
        score: 0,
        max: 25,
        skipped: false,
    };
    (summary, pillar)
}
