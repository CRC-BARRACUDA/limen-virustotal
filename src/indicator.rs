//! What is being asked about: a file's hash, a URL, a domain or an IP address —
//! read out of whatever shape it arrived in.
//!
//! Indicators are passed around made safe to paste (`hxxps://evil[.]test`) and
//! labelled by the lists they come out of (`URL: https://…`). Both are undone
//! here, so what was copied out of a report can be pasted in as it is.

use base64::Engine as _;

/// One thing VirusTotal can be asked about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Indicator {
    /// A file, by its MD5, SHA-1 or SHA-256 in lower-case hex.
    File(String),
    Url(String),
    Domain(String),
    Ip(String),
}

impl Indicator {
    /// The catalogue key of what kind it is.
    pub(crate) fn kind_key(&self) -> &'static str {
        match self {
            Indicator::File(_) => "kind.file",
            Indicator::Url(_) => "kind.url",
            Indicator::Domain(_) => "kind.domain",
            Indicator::Ip(_) => "kind.ip",
        }
    }

    /// The same, as one word for other modules.
    pub(crate) fn kind(&self) -> &'static str {
        self.kind_key().trim_start_matches("kind.")
    }

    /// The indicator itself, as it is written.
    pub(crate) fn value(&self) -> &str {
        match self {
            Indicator::File(v) | Indicator::Url(v) | Indicator::Domain(v) | Indicator::Ip(v) => v,
        }
    }

    /// Where the API keeps it, under `/api/v3/`.
    ///
    /// Made only of what was checked on the way in — hex, a domain's letters,
    /// an address, or base64 — so nothing in it can be read as anything but a
    /// path.
    pub(crate) fn api_path(&self) -> String {
        match self {
            Indicator::File(hash) => format!("files/{hash}"),
            // A URL's identifier is the URL in unpadded URL-safe base64.
            Indicator::Url(url) => {
                format!("urls/{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(url))
            }
            Indicator::Domain(domain) => format!("domains/{domain}"),
            Indicator::Ip(ip) => format!("ip_addresses/{ip}"),
        }
    }

    /// Its page on VirusTotal, for a browser — which needs no API key.
    pub(crate) fn page(&self) -> String {
        const SITE: &str = "https://www.virustotal.com/gui";
        match self {
            Indicator::File(hash) => format!("{SITE}/file/{hash}"),
            Indicator::Domain(domain) => format!("{SITE}/domain/{domain}"),
            Indicator::Ip(ip) => format!("{SITE}/ip-address/{ip}"),
            // A URL's page is found by searching for it; the search takes it
            // percent-encoded.
            Indicator::Url(url) => format!("{SITE}/search/{}", percent_encoded(url)),
        }
    }
}

/// Everything but letters, digits and `-._~`, as `%XX`.
fn percent_encoded(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Undo what makes an indicator safe to paste: `hxxp` for `http`, `[.]` and
/// `(.)` for a dot, `[@]` for an at-sign, `[:]` for a colon.
fn refanged(s: &str) -> String {
    let mut out = s.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("[@]", "@").replace("[:]", ":");
    for (safe, live) in [("hxxps://", "https://"), ("hxxp://", "http://")] {
        if out.len() >= safe.len() && out[..safe.len()].eq_ignore_ascii_case(safe) {
            out = format!("{live}{}", &out[safe.len()..]);
        }
    }
    out
}

/// Whether this is a domain name: labels of letters, digits and hyphens, at
/// least two of them, the last not all digits.
fn is_domain(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    s.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        && labels.last().is_some_and(|tld| tld.chars().any(|c| c.is_ascii_alphabetic()))
}

/// Read an indicator out of what was typed, pasted or handed over.
///
/// `None` when it is none of the four kinds — which is said, rather than sent
/// to VirusTotal to see what it makes of it.
pub(crate) fn read(given: &str) -> Option<Indicator> {
    let mut text = given.trim();
    // The label a list of indicators puts in front: `URL: …`, `IP: …`.
    if let Some((label, rest)) = text.split_once(": ") {
        if !label.is_empty() && label.len() <= 10 && label.chars().all(|c| c.is_ascii_alphabetic()) {
            text = rest.trim();
        }
    }
    if text.is_empty() || text.chars().any(char::is_whitespace) {
        return None;
    }
    let text = refanged(text);

    // A hash: the three lengths VirusTotal looks files up by.
    if matches!(text.len(), 32 | 40 | 64) && text.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(Indicator::File(text.to_ascii_lowercase()));
    }
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        // Something after the scheme, and nothing a URL cannot hold.
        let rest = &text[text.find("://")? + 3..];
        if rest.is_empty() || text.chars().any(|c| c.is_control() || c == '"') {
            return None;
        }
        return Some(Indicator::Url(text));
    }
    if let Ok(ip) = text.parse::<std::net::IpAddr>() {
        return Some(Indicator::Ip(ip.to_string()));
    }
    // An e-mail address is asked about by where it is at.
    let host = text.rsplit_once('@').map_or(text.as_str(), |(_, domain)| domain);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    is_domain(&host).then_some(Indicator::Domain(host))
}
