use std::env;
use std::process;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand, ValueEnum};
use reqwest::redirect::Policy;
use url::Url;

use jpshield::dns_audit::run_dns_audit;
use jpshield::model::{AuditFinding, AuditReport, Lang, PillarScore};
use jpshield::report::{compute_grade, format_markdown_report, print_text_report};
use jpshield::supply_chain::analyze_supply_chain;
use jpshield::tls_audit::run_tls_audit;
use jpshield::vendors::{MAIL_VENDORS, WEB_VENDORS};
use jpshield::web_audit::analyze_web_hygiene;

#[derive(Parser)]
#[command(
    name = "jpshield",
    version,
    about = "Strictly passive Japanese web perimeter, 3rd-party supply-chain (JS/SPF/MX), and Post-Quantum TLS (X25519MLKEM768) auditor"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Markdown,
}

#[derive(Clone, Copy, ValueEnum)]
enum LangArg {
    Auto,
    Ja,
    En,
}

impl LangArg {
    fn resolve(self) -> Lang {
        match self {
            LangArg::Ja => Lang::Ja,
            LangArg::En => Lang::En,
            LangArg::Auto => {
                for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
                    if let Ok(v) = env::var(key) {
                        if v.to_lowercase().starts_with("ja") {
                            return Lang::Ja;
                        }
                    }
                }
                Lang::En
            }
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Run a strictly passive security & supply-chain audit on a URL or domain
    Audit {
        /// Domain or URL to audit (e.g., example.co.jp or https://example.co.jp)
        target: String,

        /// Output format
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,

        /// Output language (auto detects LANG=ja*)
        #[arg(short, long, value_enum, default_value_t = LangArg::Auto)]
        lang: LangArg,

        /// Request / handshake timeout in seconds
        #[arg(long, default_value_t = 15)]
        timeout_secs: u64,

        /// Skip DNS SPF/DMARC/MX/CAA audit (useful for localhost testing)
        #[arg(long)]
        no_dns: bool,

        /// Skip direct TLS / Post-Quantum X25519MLKEM768 handshake probe
        #[arg(long)]
        no_tls: bool,

        /// Exit with code 1 if normalized score (0-100) is below this threshold
        #[arg(long)]
        fail_below: Option<u8>,
    },

    /// List built-in Japanese & global 3rd-party web and email vendor signatures
    Vendors,
}

fn normalize_target_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        Url::parse(trimmed).map_err(|e| format!("invalid URL '{}': {}", raw, e))
    } else {
        Url::parse(&format!("https://{}", trimmed))
            .map_err(|e| format!("invalid domain '{}': {}", raw, e))
    }
}

async fn check_http_redirect(host: &str, timeout_secs: u64) -> Option<bool> {
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(timeout_secs.min(6)))
        .user_agent(format!(
            "jpshield/{} (passive-audit)",
            env!("CARGO_PKG_VERSION")
        ))
        .build()
        .ok()?;
    let resp = client.get(format!("http://{}/", host)).send().await.ok()?;
    if resp.status().is_redirection() {
        if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
            return Some(loc.to_ascii_lowercase().starts_with("https://"));
        }
    }
    Some(false)
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Vendors => {
            println!("=== 3rd-Party Web Vendors ({}) ===", WEB_VENDORS.len());
            for v in WEB_VENDORS {
                println!(
                    "  {:<38} {:<18} risk={:<6} ({})",
                    v.name,
                    v.category,
                    v.risk_level,
                    v.domain_suffixes.join(", ")
                );
            }
            println!(
                "\n=== Email / Marketing Vendors ({}) ===",
                MAIL_VENDORS.len()
            );
            for v in MAIL_VENDORS {
                println!(
                    "  {:<38} {:<20} ({})",
                    v.name,
                    v.category,
                    v.patterns.join(", ")
                );
            }
        }

        Commands::Audit {
            target,
            format,
            lang,
            timeout_secs,
            no_dns,
            no_tls,
            fail_below,
        } => {
            let lang = lang.resolve();
            let start = Instant::now();
            let target_url = match normalize_target_url(&target) {
                Ok(u) => u,
                Err(e) => {
                    eprintln!("jpshield error: {}", e);
                    process::exit(2);
                }
            };
            let host = match target_url.host_str() {
                Some(h) => h.to_string(),
                None => {
                    eprintln!("jpshield error: target URL has no host");
                    process::exit(2);
                }
            };
            let tls_port = target_url.port().unwrap_or(443);

            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(timeout_secs))
                .redirect(Policy::limited(5))
                .user_agent(format!(
                    "jpshield/{} (strictly-passive-audit; +https://github.com/ronskii2/jpshield)",
                    env!("CARGO_PKG_VERSION")
                ))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("jpshield HTTP client error: {}", e);
                    process::exit(2);
                }
            };

            let resp = match client.get(target_url.clone()).send().await {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("jpshield fetch error for {}: {}", target_url, e);
                    process::exit(2);
                }
            };

            let final_url = resp.url().clone();
            let status_code = resp.status().as_u16();
            let headers = resp.headers().clone();
            let html = match resp.text().await {
                Ok(body) => body,
                Err(e) => {
                    eprintln!("jpshield body read error: {}", e);
                    process::exit(2);
                }
            };

            let mut findings: Vec<AuditFinding> = Vec::new();
            let mut pillars: Vec<PillarScore> = Vec::new();

            // Pillar 4: Web hygiene & Japanese stack
            let (web_summary, web_pillar) = analyze_web_hygiene(
                final_url.as_str(),
                status_code,
                &headers,
                &html,
                &mut findings,
            );
            let hsts_present = web_summary.hsts.is_some();
            let csp_restricts_scripts = web_summary.csp_restricts_scripts;

            // Pillar 1: 3rd-party web supply-chain
            let (sc_summary, sc_pillar) =
                analyze_supply_chain(&final_url, &html, csp_restricts_scripts, &mut findings);
            pillars.push(sc_pillar);

            // Pillar 2: DNS email & contractor supply-chain
            let dns_summary = if no_dns {
                pillars.push(PillarScore {
                    name: "dns_email".to_string(),
                    score: 0,
                    max: 25,
                    skipped: true,
                });
                None
            } else {
                let (d_sum, d_pil) =
                    run_dns_audit(final_url.host_str().unwrap_or(&host), &mut findings).await;
                pillars.push(d_pil);
                Some(d_sum)
            };

            // Pillar 3: TLS & Post-Quantum X25519MLKEM768
            let tls_summary = if no_tls || final_url.scheme() != "https" {
                pillars.push(PillarScore {
                    name: "tls_transport".to_string(),
                    score: 0,
                    max: 25,
                    skipped: true,
                });
                None
            } else {
                let tls_host = final_url.host_str().unwrap_or(&host).to_string();
                let http_redir = check_http_redirect(&tls_host, timeout_secs).await;
                let (t_sum, t_pil) = run_tls_audit(
                    &tls_host,
                    tls_port,
                    http_redir,
                    hsts_present,
                    timeout_secs,
                    &mut findings,
                )
                .await;
                pillars.push(t_pil);
                Some(t_sum)
            };

            pillars.push(web_pillar);

            let raw_score: u32 = pillars
                .iter()
                .filter(|p| !p.skipped)
                .map(|p| p.score as u32)
                .sum();
            let raw_max: u32 = pillars
                .iter()
                .filter(|p| !p.skipped)
                .map(|p| p.max as u32)
                .sum();
            let norm_score = if raw_max > 0 {
                ((raw_score as f64 / raw_max as f64) * 100.0).round() as u8
            } else {
                0
            };
            let grade = compute_grade(norm_score, 100);

            // Sort findings highest severity first
            findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));

            let report = AuditReport {
                tool: "jpshield".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                target: final_url.to_string(),
                passive_only: true,
                score: norm_score,
                max_score: 100,
                grade,
                elapsed_ms: start.elapsed().as_millis(),
                pillars,
                web: Some(web_summary),
                supply_chain: Some(sc_summary),
                dns: dns_summary,
                tls: tls_summary,
                findings,
            };

            match format {
                OutputFormat::Text => print_text_report(&report, lang),
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                    );
                }
                OutputFormat::Markdown => println!("{}", format_markdown_report(&report, lang)),
            }

            if let Some(min) = fail_below {
                if report.score < min {
                    process::exit(1);
                }
            }
        }
    }
}
