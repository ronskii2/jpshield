pub struct WebVendor {
    pub name: &'static str,
    pub category: &'static str,
    pub risk_level: &'static str,
    pub domain_suffixes: &'static [&'static str],
}

pub struct MailVendor {
    pub name: &'static str,
    pub category: &'static str,
    pub patterns: &'static [&'static str],
}

/// Curated catalog of third-party web script/embed vendors commonly seen on Japanese sites.
pub static WEB_VENDORS: &[WebVendor] = &[
    // --- Payment JS (highest sensitivity: executes alongside checkout forms) ---
    WebVendor {
        name: "PAY.JP",
        category: "payment_js",
        risk_level: "high",
        domain_suffixes: &["js.pay.jp", "pay.jp"],
    },
    WebVendor {
        name: "GMO Payment Gateway",
        category: "payment_js",
        risk_level: "high",
        domain_suffixes: &["mul-pay.jp", "gmo-pg.com"],
    },
    WebVendor {
        name: "SB Payment Service",
        category: "payment_js",
        risk_level: "high",
        domain_suffixes: &["sps-system.com", "sbpayment.jp"],
    },
    WebVendor {
        name: "KOMOJU",
        category: "payment_js",
        risk_level: "high",
        domain_suffixes: &["komoju.com"],
    },
    WebVendor {
        name: "Stripe.js",
        category: "payment_js",
        risk_level: "high",
        domain_suffixes: &["js.stripe.com", "stripe.com"],
    },
    WebVendor {
        name: "PayPal",
        category: "payment_js",
        risk_level: "high",
        domain_suffixes: &["paypal.com", "paypalobjects.com"],
    },
    WebVendor {
        name: "Amazon Pay",
        category: "payment_js",
        risk_level: "high",
        domain_suffixes: &["payments-jp.amazon.com", "static-fe.payments-amazon.com"],
    },
    // --- Tag Managers (can dynamically inject arbitrary 3rd-party JS) ---
    WebVendor {
        name: "Google Tag Manager",
        category: "tag_manager",
        risk_level: "high",
        domain_suffixes: &["googletagmanager.com"],
    },
    WebVendor {
        name: "Yahoo! JAPAN Tag Manager (YTM)",
        category: "tag_manager",
        risk_level: "high",
        domain_suffixes: &["s.yjtag.jp", "yjtag.jp"],
    },
    WebVendor {
        name: "Adobe Launch / DTM",
        category: "tag_manager",
        risk_level: "high",
        domain_suffixes: &["assets.adobedtm.com"],
    },
    WebVendor {
        name: "Tealium",
        category: "tag_manager",
        risk_level: "high",
        domain_suffixes: &["tiqcdn.com"],
    },
    // --- Japanese CX / Customer Data / Marketing / Chat (major 2026 supply-chain vector) ---
    WebVendor {
        name: "Plaid KARTE",
        category: "cx_customer_data",
        risk_level: "high",
        domain_suffixes: &["karte.io", "cdn-blocks.karte.io"],
    },
    WebVendor {
        name: "LINE Tag / LIFF",
        category: "analytics_ads",
        risk_level: "medium",
        domain_suffixes: &["scdn.line-apps.com", "d.line-scdn.net", "line-scdn.net"],
    },
    WebVendor {
        name: "Yahoo! JAPAN Ads / Analytics",
        category: "analytics_ads",
        risk_level: "medium",
        domain_suffixes: &["s.yimg.jp", "b97.yahoo.co.jp", "b92.yahoo.co.jp"],
    },
    WebVendor {
        name: "Rakuten Marketing / Analytics",
        category: "analytics_ads",
        risk_level: "medium",
        domain_suffixes: &["r.r10s.jp", "grp15.ias.rakuten.co.jp", "rakuten.co.jp"],
    },
    WebVendor {
        name: "Cybozu / kintone",
        category: "saas_embed",
        risk_level: "medium",
        domain_suffixes: &["cybozu.com", "kintoneapp.com"],
    },
    WebVendor {
        name: "ChatPlus (チャットプラス)",
        category: "support_chat",
        risk_level: "medium",
        domain_suffixes: &["app.chatplus.jp", "chatplus.jp"],
    },
    WebVendor {
        name: "Channel.io (チャネルトーク)",
        category: "support_chat",
        risk_level: "medium",
        domain_suffixes: &["cdn.channel.io", "channel.io"],
    },
    WebVendor {
        name: "Zendesk",
        category: "support_chat",
        risk_level: "medium",
        domain_suffixes: &["zdassets.com", "zendesk.com"],
    },
    WebVendor {
        name: "Intercom",
        category: "support_chat",
        risk_level: "medium",
        domain_suffixes: &["widget.intercom.io", "intercomcdn.com"],
    },
    WebVendor {
        name: "HubSpot",
        category: "cx_customer_data",
        risk_level: "medium",
        domain_suffixes: &[
            "js.hs-scripts.com",
            "hs-analytics.net",
            "hsforms.net",
            "hubspot.com",
        ],
    },
    WebVendor {
        name: "Salesforce / Pardot",
        category: "cx_customer_data",
        risk_level: "medium",
        domain_suffixes: &["pi.pardot.com", "force.com", "salesforce.com"],
    },
    WebVendor {
        name: "Marketo (Adobe)",
        category: "cx_customer_data",
        risk_level: "medium",
        domain_suffixes: &["munchkin.marketo.net", "mktoresp.com"],
    },
    WebVendor {
        name: "SATORI (MA)",
        category: "cx_customer_data",
        risk_level: "medium",
        domain_suffixes: &["satori.segs.jp", "segs.jp"],
    },
    WebVendor {
        name: "b->dash (DataX)",
        category: "cx_customer_data",
        risk_level: "medium",
        domain_suffixes: &["bdash-cloud.com"],
    },
    WebVendor {
        name: "UserInsight / UserLocal",
        category: "analytics_ads",
        risk_level: "medium",
        domain_suffixes: &["userlocal.jp", "uim.jp"],
    },
    WebVendor {
        name: "Ptengine",
        category: "analytics_ads",
        risk_level: "medium",
        domain_suffixes: &["ptengine.jp", "ptengine.com"],
    },
    // --- Global Analytics, Ads & Telemetry ---
    WebVendor {
        name: "Google Analytics",
        category: "analytics_ads",
        risk_level: "low",
        domain_suffixes: &["google-analytics.com"],
    },
    WebVendor {
        name: "Meta Pixel (Facebook)",
        category: "analytics_ads",
        risk_level: "medium",
        domain_suffixes: &["connect.facebook.net", "facebook.com"],
    },
    WebVendor {
        name: "TikTok Pixel",
        category: "analytics_ads",
        risk_level: "medium",
        domain_suffixes: &["analytics.tiktok.com"],
    },
    WebVendor {
        name: "X (Twitter) Ads / Widgets",
        category: "analytics_ads",
        risk_level: "low",
        domain_suffixes: &[
            "static.ads-twitter.com",
            "platform.twitter.com",
            "platform.x.com",
        ],
    },
    WebVendor {
        name: "Criteo",
        category: "analytics_ads",
        risk_level: "medium",
        domain_suffixes: &["static.criteo.net", "criteo.com"],
    },
    WebVendor {
        name: "Microsoft Clarity",
        category: "analytics_ads",
        risk_level: "medium",
        domain_suffixes: &["clarity.ms"],
    },
    WebVendor {
        name: "Hotjar",
        category: "analytics_ads",
        risk_level: "medium",
        domain_suffixes: &["static.hotjar.com"],
    },
    WebVendor {
        name: "Sentry",
        category: "telemetry",
        risk_level: "low",
        domain_suffixes: &["browser.sentry-cdn.com", "sentry.io"],
    },
    WebVendor {
        name: "Datadog RUM",
        category: "telemetry",
        risk_level: "low",
        domain_suffixes: &["datadoghq-browser-agent.com"],
    },
    WebVendor {
        name: "Cloudflare Web Analytics / Challenges",
        category: "cdn_security",
        risk_level: "low",
        domain_suffixes: &["static.cloudflareinsights.com", "challenges.cloudflare.com"],
    },
    WebVendor {
        name: "Google reCAPTCHA",
        category: "cdn_security",
        risk_level: "low",
        domain_suffixes: &[
            "recaptcha.google.com",
            "www.google.com",
            "www.gstatic.com",
            "recaptcha.net",
        ],
    },
    // --- Public JS CDNs (high risk if loaded without SRI!) ---
    WebVendor {
        name: "jsDelivr CDN",
        category: "public_cdn",
        risk_level: "medium",
        domain_suffixes: &["cdn.jsdelivr.net"],
    },
    WebVendor {
        name: "cdnjs (Cloudflare)",
        category: "public_cdn",
        risk_level: "medium",
        domain_suffixes: &["cdnjs.cloudflare.com"],
    },
    WebVendor {
        name: "unpkg CDN",
        category: "public_cdn",
        risk_level: "medium",
        domain_suffixes: &["unpkg.com"],
    },
    WebVendor {
        name: "Google Hosted Libraries / Fonts",
        category: "public_cdn",
        risk_level: "low",
        domain_suffixes: &["ajax.googleapis.com", "fonts.googleapis.com"],
    },
    WebVendor {
        name: "Adobe Fonts (Typekit)",
        category: "public_cdn",
        risk_level: "low",
        domain_suffixes: &["use.typekit.net"],
    },
];

/// Curated catalog of Japanese & global email/marketing SaaS vendors found in SPF/MX records.
pub static MAIL_VENDORS: &[MailVendor] = &[
    MailVendor {
        name: "Arara / repica (アララ メール配信)",
        category: "jp_email_marketing",
        patterns: &["arara.com", "repica.jp", "m-b.jp", "maildealer"],
    },
    MailVendor {
        name: "Cuenote (ユミルリンク)",
        category: "jp_email_marketing",
        patterns: &["cuenote.jp", "cuenote.ne.jp"],
    },
    MailVendor {
        name: "Blastmail (ブラストメール)",
        category: "jp_email_marketing",
        patterns: &["bme.jp", "blastmail.jp"],
    },
    MailVendor {
        name: "Customers Mail Cloud (HENNGE / ディーツー)",
        category: "jp_email_relay",
        patterns: &["smtps.jp", "hdems.com", "hennge"],
    },
    MailVendor {
        name: "SendGrid (Twilio)",
        category: "email_relay",
        patterns: &["sendgrid.net"],
    },
    MailVendor {
        name: "Amazon SES",
        category: "email_relay",
        patterns: &["amazonses.com"],
    },
    MailVendor {
        name: "Mailgun",
        category: "email_relay",
        patterns: &["mailgun.org"],
    },
    MailVendor {
        name: "Mailchimp",
        category: "email_marketing",
        patterns: &["mcsv.net", "mailchimp.com"],
    },
    MailVendor {
        name: "Benchmark Email",
        category: "email_marketing",
        patterns: &["bmsend.com", "benchmarkemail.com"],
    },
    MailVendor {
        name: "Postmark",
        category: "email_relay",
        patterns: &["mtasv.net", "postmarkapp.com"],
    },
    MailVendor {
        name: "Brevo (Sendinblue)",
        category: "email_marketing",
        patterns: &["sendinblue.com", "brevo.com"],
    },
    MailVendor {
        name: "Google Workspace",
        category: "corporate_mail",
        patterns: &[
            "_spf.google.com",
            "google.com",
            "googlemail.com",
            "aspmx.l.google.com",
        ],
    },
    MailVendor {
        name: "Microsoft 365",
        category: "corporate_mail",
        patterns: &["spf.protection.outlook.com", "mail.protection.outlook.com"],
    },
    MailVendor {
        name: "Sakura Internet (さくらインターネット)",
        category: "jp_hosting_mail",
        patterns: &["sakura.ne.jp", "sakura.ad.jp"],
    },
    MailVendor {
        name: "Xserver (エックスサーバー)",
        category: "jp_hosting_mail",
        patterns: &["xserver.jp"],
    },
    MailVendor {
        name: "GMO / Onamae / ConoHa",
        category: "jp_hosting_mail",
        patterns: &[
            "onamae.ne.jp",
            "conoha.io",
            "gmo.jp",
            "gmoserver.jp",
            "lolipop.jp",
        ],
    },
    MailVendor {
        name: "IIJ (インターネットイニシアティブ)",
        category: "jp_hosting_mail",
        patterns: &["iij.ad.jp", "iijgio.jp"],
    },
    MailVendor {
        name: "Cybozu / kintone",
        category: "jp_saas_mail",
        patterns: &["cybozu.com", "cybozu.co.jp"],
    },
    MailVendor {
        name: "freee",
        category: "jp_saas_mail",
        patterns: &["freee.co.jp"],
    },
    MailVendor {
        name: "Salesforce / Pardot",
        category: "crm_marketing",
        patterns: &["_spf.salesforce.com", "pardot.com", "exacttarget.com"],
    },
    MailVendor {
        name: "HubSpot",
        category: "crm_marketing",
        patterns: &["hubspotemail.net", "hubspot.net"],
    },
    MailVendor {
        name: "Zendesk",
        category: "support_mail",
        patterns: &["mail.zendesk.com", "zendesk.com"],
    },
    MailVendor {
        name: "Cloudflare Email Routing",
        category: "email_relay",
        patterns: &["mx.cloudflare.net", "_spf.mx.cloudflare.net"],
    },
];

pub fn match_web_vendor(host: &str) -> Option<&'static WebVendor> {
    let h = host.to_ascii_lowercase();
    for v in WEB_VENDORS {
        for suffix in v.domain_suffixes {
            if h == *suffix || h.ends_with(&format!(".{}", suffix)) {
                return Some(v);
            }
        }
    }
    None
}

pub fn match_mail_vendor(record_token: &str) -> Option<&'static MailVendor> {
    let lower = record_token.to_ascii_lowercase();
    for v in MAIL_VENDORS {
        for pat in v.patterns {
            if lower.contains(pat) {
                return Some(v);
            }
        }
    }
    None
}
