use colored::Colorize;

use crate::model::{AuditReport, Lang, Severity};

pub fn compute_grade(score: u8, max: u8) -> String {
    if max == 0 {
        return "N/A".to_string();
    }
    let pct = (score as f64 / max as f64) * 100.0;
    if pct >= 90.0 {
        "A".to_string()
    } else if pct >= 80.0 {
        "B".to_string()
    } else if pct >= 65.0 {
        "C".to_string()
    } else if pct >= 50.0 {
        "D".to_string()
    } else {
        "F".to_string()
    }
}

pub fn print_text_report(r: &AuditReport, lang: Lang) {
    let header = match lang {
        Lang::Ja => format!(
            "jpshield パッシブ監査レポート — {} ({} ms)",
            r.target, r.elapsed_ms
        ),
        Lang::En => format!(
            "jpshield Passive Security Audit — {} ({} ms)",
            r.target, r.elapsed_ms
        ),
    };
    println!("{}", header.bold());
    println!("{}", "=".repeat(76));

    let grade_colored = match r.grade.as_str() {
        "A" => r.grade.green().bold(),
        "B" => r.grade.cyan().bold(),
        "C" => r.grade.yellow().bold(),
        _ => r.grade.red().bold(),
    };
    match lang {
        Lang::Ja => println!(
            "総合スコア: {}/{} (グレード {})  [厳格パッシブモード: 通常GET・公開DNS・TLSのみ]",
            r.score, r.max_score, grade_colored
        ),
        Lang::En => println!(
            "Overall Score: {}/{} (Grade {})  [strictly passive: GET / + public DNS + TLS only]",
            r.score, r.max_score, grade_colored
        ),
    }

    println!();
    for p in &r.pillars {
        if p.skipped {
            continue;
        }
        let label = match (p.name.as_str(), lang) {
            ("supply_chain", Lang::Ja) => "1. 外部JS・サプライチェーン",
            ("supply_chain", Lang::En) => "1. 3rd-Party Web Supply-Chain",
            ("dns_email", Lang::Ja) => "2. メール・委託先DNS (SPF/DMARC)",
            ("dns_email", Lang::En) => "2. Email & Contractor DNS",
            ("tls_transport", Lang::Ja) => "3. TLS・耐量子暗号 (ML-KEM)",
            ("tls_transport", Lang::En) => "3. Transport & Post-Quantum TLS",
            ("web_hygiene", Lang::Ja) => "4. 国内スタック・Webヘッダー",
            ("web_hygiene", Lang::En) => "4. Stack & Web Hygiene",
            (other, _) => other,
        };
        println!("  {:<36} {:>2} / {}", label, p.score, p.max);
    }

    if let Some(ref web) = r.web {
        println!();
        let stack_str = if web.detected_stack.is_empty() {
            match lang {
                Lang::Ja => "（パッシブ検出なし）".to_string(),
                Lang::En => "(none detected passively)".to_string(),
            }
        } else {
            web.detected_stack.join(", ")
        };
        match lang {
            Lang::Ja => println!("検出スタック: {}", stack_str.cyan()),
            Lang::En => println!("Detected stack: {}", stack_str.cyan()),
        }
    }

    if let Some(ref sc) = r.supply_chain {
        println!();
        match lang {
            Lang::Ja => println!(
                "サードパーティWeb依存 ({} 外部JS, SRI適用 {}, 外部ドメイン {}):",
                sc.total_external_scripts,
                sc.external_scripts_with_sri,
                sc.unique_third_party_hosts.len()
            ),
            Lang::En => println!(
                "3rd-Party Web Dependencies ({} external scripts, {} with SRI, {} external hosts):",
                sc.total_external_scripts,
                sc.external_scripts_with_sri,
                sc.unique_third_party_hosts.len()
            ),
        }
        if sc.recognized_vendors.is_empty() && sc.unrecognized_script_hosts.is_empty() {
            println!("  (none)");
        } else {
            for v in &sc.recognized_vendors {
                println!(
                    "  - {} [{} / risk:{}] -> {} ({}{})",
                    v.vendor.bold(),
                    v.category,
                    v.risk_level,
                    v.host,
                    v.element,
                    if v.has_sri { ", SRI" } else { "" }
                );
            }
            for h in &sc.unrecognized_script_hosts {
                println!("  - {} [unclassified external script host]", h);
            }
        }
    }

    if let Some(ref dns) = r.dns {
        println!();
        match lang {
            Lang::Ja => println!(
                "メール・委託先DNS ({}): SPF={} (参照{}), DMARC={}, CAA={}, MTA-STS={}",
                dns.domain,
                dns.spf_policy,
                dns.spf_estimated_lookups,
                dns.dmarc_policy,
                if dns.caa_records.is_empty() {
                    "なし"
                } else {
                    "あり"
                },
                if dns.mta_sts_present {
                    "あり"
                } else {
                    "なし"
                }
            ),
            Lang::En => println!(
                "Email & Contractor DNS ({}): SPF={} (lookups={}), DMARC={}, CAA={}, MTA-STS={}",
                dns.domain,
                dns.spf_policy,
                dns.spf_estimated_lookups,
                dns.dmarc_policy,
                if dns.caa_records.is_empty() {
                    "none"
                } else {
                    "present"
                },
                if dns.mta_sts_present { "yes" } else { "no" }
            ),
        }
        for mv in &dns.mail_vendors {
            println!(
                "  - {} [{} via {}] ({})",
                mv.vendor.bold(),
                mv.category,
                mv.source,
                mv.record
            );
        }
    }

    if let Some(ref tls) = r.tls {
        println!();
        let pq_label = if tls.pq_x25519mlkem768 {
            "X25519MLKEM768 ✓".green().bold()
        } else {
            "classical only".yellow()
        };
        match lang {
            Lang::Ja => println!(
                "TLS / 耐量子暗号: proto={}, kx={} ({}), 証明書残日数={}",
                tls.protocol_version.as_deref().unwrap_or("N/A"),
                tls.key_exchange_group.as_deref().unwrap_or("N/A"),
                pq_label,
                tls.cert_days_remaining
                    .map(|d| format!("{}日", d))
                    .unwrap_or_else(|| "N/A".to_string())
            ),
            Lang::En => println!(
                "TLS / Post-Quantum: proto={}, kx={} ({}), cert_days_remaining={}",
                tls.protocol_version.as_deref().unwrap_or("N/A"),
                tls.key_exchange_group.as_deref().unwrap_or("N/A"),
                pq_label,
                tls.cert_days_remaining
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "N/A".to_string())
            ),
        }
    }

    println!();
    match lang {
        Lang::Ja => println!("検出事項 ({} 件):", r.findings.len()),
        Lang::En => println!("Findings ({}):", r.findings.len()),
    }
    if r.findings.is_empty() {
        match lang {
            Lang::Ja => println!("  {} 重大な改善項目はありません。", "✓".green().bold()),
            Lang::En => println!("  {} No issues detected.", "✓".green().bold()),
        }
    } else {
        for (idx, f) in r.findings.iter().enumerate() {
            let badge = match f.severity {
                Severity::Critical => f.severity.as_str().red().bold(),
                Severity::High => f.severity.as_str().red(),
                Severity::Medium => f.severity.as_str().yellow().bold(),
                Severity::Low => f.severity.as_str().cyan(),
                Severity::Info => f.severity.as_str().dimmed(),
            };
            let (title, detail, action) = match lang {
                Lang::Ja => (&f.title_ja, &f.detail_ja, &f.action_ja),
                Lang::En => (&f.title_en, &f.detail_en, &f.action_en),
            };
            println!("  [{}] {} {} — {}", idx + 1, badge, f.id.bold(), title);
            println!("      {}", detail);
            match lang {
                Lang::Ja => println!("      対処: {}", action),
                Lang::En => println!("      Action: {}", action),
            }
        }
    }
}

pub fn format_markdown_report(r: &AuditReport, lang: Lang) -> String {
    let mut md = String::new();
    match lang {
        Lang::Ja => {
            md.push_str(&format!(
                "# jpshield パッシブ監査レポート: `{}`\n\n",
                r.target
            ));
            md.push_str(&format!(
                "- **総合スコア:** `{}/{}` (グレード **{}**)\n- **監査モード:** 厳格パッシブ（通常 `GET /`・公開DNS・TLSハンドシェイクのみ）\n- **所要時間:** {} ms\n\n",
                r.score, r.max_score, r.grade, r.elapsed_ms
            ));
            md.push_str("## 領域別スコア\n\n| 領域 | スコア |\n|---|---:|\n");
        }
        Lang::En => {
            md.push_str(&format!(
                "# jpshield Passive Security Audit: `{}`\n\n",
                r.target
            ));
            md.push_str(&format!(
                "- **Overall Score:** `{}/{}` (Grade **{}**)\n- **Mode:** Strictly passive (normal `GET /`, public DNS, TLS handshake only)\n- **Elapsed:** {} ms\n\n",
                r.score, r.max_score, r.grade, r.elapsed_ms
            ));
            md.push_str("## Pillar Scores\n\n| Pillar | Score |\n|---|---:|\n");
        }
    }

    for p in &r.pillars {
        if !p.skipped {
            md.push_str(&format!("| `{}` | {} / {} |\n", p.name, p.score, p.max));
        }
    }

    if let Some(ref sc) = r.supply_chain {
        md.push_str(match lang {
            Lang::Ja => "\n## サードパーティWebサプライチェーン\n\n",
            Lang::En => "\n## 3rd-Party Web Supply-Chain\n\n",
        });
        if sc.recognized_vendors.is_empty() && sc.unrecognized_script_hosts.is_empty() {
            md.push_str("- None detected\n");
        } else {
            for v in &sc.recognized_vendors {
                md.push_str(&format!(
                    "- **{}** (`{}` / risk: `{}`) — `{}` (`{}`{})\n",
                    v.vendor,
                    v.category,
                    v.risk_level,
                    v.host,
                    v.element,
                    if v.has_sri { ", SRI" } else { "" }
                ));
            }
            for h in &sc.unrecognized_script_hosts {
                md.push_str(&format!("- `{}` (unclassified external script host)\n", h));
            }
        }
    }

    if let Some(ref dns) = r.dns {
        md.push_str(match lang {
            Lang::Ja => "\n## メール・委託先DNSマップ\n\n",
            Lang::En => "\n## Email & Contractor DNS Map\n\n",
        });
        md.push_str(&format!(
            "- SPF: `{}` (estimated lookups: {})\n- DMARC: `{}`\n- CAA: {}\n- MTA-STS: {}\n",
            dns.spf_policy,
            dns.spf_estimated_lookups,
            dns.dmarc_policy,
            if dns.caa_records.is_empty() {
                "none"
            } else {
                "present"
            },
            if dns.mta_sts_present { "yes" } else { "no" }
        ));
        for mv in &dns.mail_vendors {
            md.push_str(&format!(
                "- **{}** (`{}` via {}) — `{}`\n",
                mv.vendor, mv.category, mv.source, mv.record
            ));
        }
    }

    md.push_str(match lang {
        Lang::Ja => "\n## 検出事項\n\n",
        Lang::En => "\n## Findings\n\n",
    });
    for f in &r.findings {
        let (title, detail, action) = match lang {
            Lang::Ja => (&f.title_ja, &f.detail_ja, &f.action_ja),
            Lang::En => (&f.title_en, &f.detail_en, &f.action_en),
        };
        md.push_str(&format!(
            "- **[{}] `{}`** — {}\n  - {}\n  - {}\n",
            f.severity.as_str(),
            f.id,
            title,
            detail,
            action
        ));
    }

    md
}
