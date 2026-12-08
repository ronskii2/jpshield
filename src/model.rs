use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Ja,
    En,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub id: String,
    pub pillar: String,
    pub severity: Severity,
    pub title_en: String,
    pub title_ja: String,
    pub detail_en: String,
    pub detail_ja: String,
    pub action_en: String,
    pub action_ja: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PillarScore {
    pub name: String,
    pub score: u8,
    pub max: u8,
    pub skipped: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThirdPartyVendorHit {
    pub vendor: String,
    pub category: String,
    pub risk_level: String,
    pub host: String,
    pub element: String,
    pub has_sri: bool,
    pub sample_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SupplyChainSummary {
    pub total_external_scripts: usize,
    pub external_scripts_with_sri: usize,
    pub unique_third_party_hosts: Vec<String>,
    pub recognized_vendors: Vec<ThirdPartyVendorHit>,
    pub unrecognized_script_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MailVendorHit {
    pub vendor: String,
    pub category: String,
    pub source: String,
    pub record: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsSummary {
    pub domain: String,
    pub spf_record: Option<String>,
    pub spf_policy: String,
    pub spf_estimated_lookups: usize,
    pub dmarc_record: Option<String>,
    pub dmarc_policy: String,
    pub mx_hosts: Vec<String>,
    pub caa_records: Vec<String>,
    pub mta_sts_present: bool,
    pub mail_vendors: Vec<MailVendorHit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsSummary {
    pub host: String,
    pub port: u16,
    pub connected: bool,
    pub protocol_version: Option<String>,
    pub cipher_suite: Option<String>,
    pub key_exchange_group: Option<String>,
    pub pq_x25519mlkem768: bool,
    pub cert_subject: Option<String>,
    pub cert_issuer: Option<String>,
    pub cert_days_remaining: Option<i64>,
    pub http_redirects_to_https: Option<bool>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebSummary {
    pub final_url: String,
    pub status_code: u16,
    pub detected_stack: Vec<String>,
    pub server_header: Option<String>,
    pub powered_by_header: Option<String>,
    pub hsts: Option<String>,
    pub csp_present: bool,
    pub csp_restricts_scripts: bool,
    pub x_content_type_options: Option<String>,
    pub frame_protection: Option<String>,
    pub referrer_policy: Option<String>,
    pub permissions_policy_present: bool,
    pub insecure_cookies: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub passive_only: bool,
    pub score: u8,
    pub max_score: u8,
    pub grade: String,
    pub elapsed_ms: u128,
    pub pillars: Vec<PillarScore>,
    pub web: Option<WebSummary>,
    pub supply_chain: Option<SupplyChainSummary>,
    pub dns: Option<DnsSummary>,
    pub tls: Option<TlsSummary>,
    pub findings: Vec<AuditFinding>,
}
