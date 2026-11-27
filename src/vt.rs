//! Asking VirusTotal, and reading what it answers.
//!
//! One request per question: `GET /api/v3/<kind>/<id>` with the key in the
//! `x-apikey` header. The answer is a large JSON object of which a person wants
//! a dozen lines; [`Report`] is those lines.

use limen_sdk_rust::Value;

use crate::indicator::Indicator;

const API: &str = "https://www.virustotal.com/api/v3";

/// How the engines that looked at it voted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Votes {
    pub malicious: u64,
    pub suspicious: u64,
    pub harmless: u64,
    pub undetected: u64,
    /// Engines that did not answer: timed out, failed, or do not handle the
    /// type. Counted so the total is the number that were asked.
    pub other: u64,
}

impl Votes {
    pub(crate) fn total(&self) -> u64 {
        self.malicious + self.suspicious + self.harmless + self.undetected + self.other
    }

    /// How many gave an opinion at all.
    pub(crate) fn answered(&self) -> u64 {
        self.malicious + self.suspicious + self.harmless + self.undetected
    }
}

/// What the votes come to. Worded by what was found, not by what it means:
/// "nothing flagged it" is not "it is safe", and the screen does not say so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Malicious,
    Suspicious,
    NotFlagged,
    /// VirusTotal has it and no engine has looked at it yet.
    NotAnalysed,
}

impl Verdict {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Verdict::Malicious => "malicious",
            Verdict::Suspicious => "suspicious",
            Verdict::NotFlagged => "not_flagged",
            Verdict::NotAnalysed => "not_analysed",
        }
    }
}

/// One engine that flagged it, and what it called it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Detection {
    pub engine: String,
    /// `malicious` or `suspicious`.
    pub category: String,
    pub name: String,
}

/// The dozen lines a person wants out of VirusTotal's answer.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Report {
    pub indicator: Indicator,
    pub votes: Votes,
    /// What is known about it, as `(catalogue key, value)` — which facts there
    /// are depends on the kind.
    pub facts: Vec<(&'static str, String)>,
    /// The engines that flagged it, the malicious ones first.
    pub detections: Vec<Detection>,
}

impl Report {
    pub(crate) fn verdict(&self) -> Verdict {
        if self.votes.malicious > 0 {
            Verdict::Malicious
        } else if self.votes.suspicious > 0 {
            Verdict::Suspicious
        } else if self.votes.answered() == 0 {
            Verdict::NotAnalysed
        } else {
            Verdict::NotFlagged
        }
    }
}

/// Why there is no report.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Failure {
    /// VirusTotal has never seen it. Not the same as "it is clean", and never
    /// said as if it were.
    NotKnown,
    /// The key was refused.
    BadKey,
    /// The key's allowance is used up for now.
    Quota,
    /// The request did not get there, or the answer was not one. In words.
    Other(String),
}

/// A Unix timestamp as `YYYY-MM-DD HH:MM UTC`.
pub(crate) fn date_text(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm): exact, and no table of
    // month lengths.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, (secs % 3600) / 60)
}

pub(crate) fn size_text(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = None;
    for u in UNITS {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = Some(u);
    }
    match unit {
        Some(u) => format!("{value:.1} {u} ({bytes} B)"),
        None => format!("{bytes} B"),
    }
}

/// Read a 200 answer for `indicator`.
pub(crate) fn parse(indicator: &Indicator, body: &str) -> Result<Report, Failure> {
    let json: Value = serde_json_from(body).ok_or_else(|| Failure::Other("the answer was not JSON".into()))?;
    let a = json.get("data").and_then(|d| d.get("attributes")).ok_or_else(|| Failure::Other("the answer has no attributes".into()))?;

    let stat = |name: &str| a.get("last_analysis_stats").and_then(|s| s.get(name)).and_then(Value::as_u64).unwrap_or(0);
    let votes = Votes {
        malicious: stat("malicious"),
        suspicious: stat("suspicious"),
        harmless: stat("harmless"),
        undetected: stat("undetected"),
        other: stat("timeout") + stat("confirmed-timeout") + stat("failure") + stat("type-unsupported"),
    };

    let text = |name: &str| a.get(name).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let when = |name: &str| a.get(name).and_then(Value::as_i64).filter(|&t| t > 0).map(date_text);
    let mut facts: Vec<(&'static str, String)> = Vec::new();
    let mut fact = |key: &'static str, value: Option<String>| {
        if let Some(value) = value {
            facts.push((key, value));
        }
    };

    match indicator {
        Indicator::File(_) => {
            fact("fact.name", text("meaningful_name"));
            fact("fact.type", text("type_description"));
            fact("fact.size", a.get("size").and_then(Value::as_u64).map(size_text));
            // What the engines agree to call it, when they do.
            fact(
                "fact.threat",
                a.get("popular_threat_classification")
                    .and_then(|p| p.get("suggested_threat_label"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
            );
            fact("fact.sha256", text("sha256"));
            fact("fact.sha1", text("sha1"));
            fact("fact.md5", text("md5"));
            fact("fact.first_seen", when("first_submission_date"));
            fact("fact.last_seen", when("last_submission_date"));
            fact("fact.seen_times", a.get("times_submitted").and_then(Value::as_u64).map(|n| n.to_string()));
        }
        Indicator::Url(_) => {
            fact("fact.title", text("title"));
            // Where it actually led, when that is not where it said.
            fact("fact.final_url", text("last_final_url").filter(|u| u != indicator.value()));
            fact("fact.first_seen", when("first_submission_date"));
            fact("fact.seen_times", a.get("times_submitted").and_then(Value::as_u64).map(|n| n.to_string()));
        }
        Indicator::Domain(_) => {
            fact("fact.registrar", text("registrar"));
            fact("fact.created", when("creation_date"));
        }
        Indicator::Ip(_) => {
            fact("fact.country", text("country"));
            fact("fact.owner", text("as_owner"));
            fact("fact.asn", a.get("asn").and_then(Value::as_u64).map(|n| format!("AS{n}")));
            fact("fact.network", text("network"));
        }
    }
    // What vendors file it under, for the kinds that are filed.
    fact(
        "fact.categories",
        a.get("categories").and_then(Value::as_object).map(|c| {
            let mut all: Vec<&str> = c.values().filter_map(Value::as_str).collect();
            all.sort_unstable();
            all.dedup();
            all.join(", ")
        }).filter(|s| !s.is_empty()),
    );
    fact("fact.tags", a.get("tags").and_then(Value::as_array).map(|t| {
        t.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
    }).filter(|s| !s.is_empty()));
    fact("fact.reputation", a.get("reputation").and_then(Value::as_i64).map(|r| r.to_string()));
    fact("fact.analysed", when("last_analysis_date"));

    let mut detections: Vec<Detection> = a
        .get("last_analysis_results")
        .and_then(Value::as_object)
        .map(|results| {
            results
                .iter()
                .filter_map(|(engine, r)| {
                    let category = r.get("category").and_then(Value::as_str)?;
                    matches!(category, "malicious" | "suspicious").then(|| Detection {
                        engine: r.get("engine_name").and_then(Value::as_str).unwrap_or(engine).to_string(),
                        category: category.to_string(),
                        name: r.get("result").and_then(Value::as_str).unwrap_or("").to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    // Malicious before suspicious, then by engine: the same order every time.
    detections.sort_by(|x, y| x.category.cmp(&y.category).then_with(|| x.engine.to_lowercase().cmp(&y.engine.to_lowercase())));

    Ok(Report { indicator: indicator.clone(), votes, facts, detections })
}

fn serde_json_from(body: &str) -> Option<Value> {
    serde_json::from_str(body).ok()
}

/// Turn an HTTP status and body into a report or a failure.
pub(crate) fn read_answer(indicator: &Indicator, status: u16, body: &str) -> Result<Report, Failure> {
    match status {
        200 => parse(indicator, body),
        404 => Err(Failure::NotKnown),
        401 => Err(Failure::BadKey),
        // A good key that may not do this — a paid feature, say — is not a bad key.
        403 => Err(Failure::Other("VirusTotal does not allow this with your API key (HTTP 403)".into())),
        429 => Err(Failure::Quota),
        other => {
            // VirusTotal says what was wrong in `error.message`.
            let said = serde_json_from(body)
                .and_then(|j| j.get("error")?.get("message")?.as_str().map(str::to_string))
                .unwrap_or_default();
            Err(Failure::Other(format!("HTTP {other} {said}").trim().to_string()))
        }
    }
}

/// Whether this could be an API key: letters and digits, of a key's length.
///
/// Checked before it goes anywhere near a request, because the request is
/// handed to curl as text — and a "key" with a quote or a newline in it would
/// be read as more than a key.
pub(crate) fn key_shaped(key: &str) -> bool {
    (32..=128).contains(&key.len()) && key.chars().all(|c| c.is_ascii_alphanumeric())
}

/// Ask VirusTotal about `indicator` with `key`: the HTTP status and the body.
///
/// Through the system's curl, as Limen's own requests go. The key is given on
/// curl's standard input, not on its command line: a command line is readable
/// by every other program on the machine for as long as the request lasts.
pub(crate) fn fetch(indicator: &Indicator, key: &str) -> Result<(u16, String), String> {
    if !key_shaped(key) {
        return Err("the API key is not letters and digits".into());
    }
    let config = format!(
        "url = \"{API}/{}\"\nheader = \"x-apikey: {key}\"\nheader = \"accept: application/json\"\n",
        indicator.api_path()
    );
    curl(&config, &[], 30)
}

/// A file on this machine, as it is asked about: by its SHA-256.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct LocalFile {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// Read `path` and work out its SHA-256 — a megabyte at a time, so a large
/// file is not held in memory to be hashed.
pub(crate) fn local_file(path: &str) -> Result<LocalFile, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let said = |e: std::io::Error| format!("{path}: {e}");
    let mut file = std::fs::File::open(path).map_err(said)?;
    if file.metadata().map_err(said)?.is_dir() {
        return Err(format!("{path}: is a folder, not a file"));
    }
    let mut hasher = Sha256::new();
    let mut block = vec![0u8; 1024 * 1024];
    let mut size = 0u64;
    loop {
        match file.read(&mut block) {
            Ok(0) => break,
            Ok(n) => {
                size += n as u64;
                hasher.update(&block[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(said(e)),
        }
    }
    let name = path.rsplit(['/', '\\']).find(|p| !p.is_empty()).unwrap_or(path).to_string();
    Ok(LocalFile {
        path: path.to_string(),
        name,
        size,
        sha256: hasher.finalize().iter().map(|b| format!("{b:02x}")).collect(),
    })
}

/// The largest file the upload address takes as it is. Past it VirusTotal has
/// to be asked for an address made for the one upload.
pub(crate) const DIRECT_UPLOAD: u64 = 32 * 1024 * 1024;
/// The largest file VirusTotal takes at all.
pub(crate) const LARGEST_UPLOAD: u64 = 650 * 1024 * 1024;

/// Run curl with `config` on its standard input and `args` on its command
/// line: the status and the body. The key only ever goes in `config`.
fn curl(config: &str, args: &[&str], seconds: u32) -> Result<(u16, String), String> {
    use limen_proto::NoConsole;
    use std::io::Write;
    use std::process::{Command, Stdio};
    let limit = seconds.to_string();
    let mut child = Command::new("curl")
        .args(["--silent", "--show-error", "--max-time", &limit, "--write-out", "\n%{http_code}", "--config", "-"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .no_console()
        .spawn()
        .map_err(|e| format!("curl could not be started: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(config.as_bytes()).map_err(|e| format!("curl could not be told what to do: {e}"))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("curl did not finish: {e}"))?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        return Err(format!("the request did not get there: {}", why.trim().trim_start_matches("curl: ")));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, status) = text.rsplit_once('\n').ok_or("curl gave no status")?;
    let status: u16 = status.trim().parse().map_err(|_| "curl gave no status".to_string())?;
    Ok((status, body.to_string()))
}

/// A path as curl's `--form` wants a file named: in quotes, with the two
/// characters that mean something inside them escaped — so a name with a comma
/// or a semicolon in it is a name, and not the start of another option.
pub(crate) fn form_file(path: &str) -> Option<String> {
    if path.chars().any(char::is_control) {
        return None;
    }
    Some(format!("file=@\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// Send the file at `path` to VirusTotal for analysis: the HTTP status and the
/// body.
///
/// This is the one thing here that sends more than a question. Whoever calls
/// it has asked the user first.
pub(crate) fn upload(file: &LocalFile, key: &str) -> Result<(u16, String), String> {
    if !key_shaped(key) {
        return Err("the API key is not letters and digits".into());
    }
    if file.size > LARGEST_UPLOAD {
        return Err("the file is larger than VirusTotal takes (650 MB)".into());
    }
    let form = form_file(&file.path).ok_or("the file's path cannot be given to curl")?;
    let headers = format!("header = \"x-apikey: {key}\"\nheader = \"accept: application/json\"\n");

    // A large file goes to an address VirusTotal makes for the one upload.
    let address = if file.size > DIRECT_UPLOAD {
        let (status, body) = curl(&format!("url = \"{API}/files/upload_url\"\n{headers}"), &[], 30)?;
        if status != 200 {
            return Ok((status, body));
        }
        let address = serde_json_from(&body)
            .and_then(|j| j.get("data")?.as_str().map(str::to_string))
            .filter(|a| a.starts_with("https://www.virustotal.com/") && !a.contains(['"', '\\', '\n']))
            .ok_or("VirusTotal gave no address to upload a large file to")?;
        address
    } else {
        format!("{API}/files")
    };
    // Long enough for a large file on a slow line.
    curl(&format!("url = \"{address}\"\n{headers}"), &["--form", &form], 1800)
}

/// How long to leave between asking how an analysis is going. A free key
/// allows four questions a minute; this asks three, and leaves one.
pub(crate) const POLL_SECONDS: u64 = 20;
/// How many times to ask before saying "still going — check again yourself".
pub(crate) const POLLS: u32 = 30;

/// The identifier VirusTotal gave an upload's analysis, from its answer —
/// only if it is made of what an identifier is made of, since it goes into the
/// next request's address.
pub(crate) fn analysis_id(upload_answer: &str) -> Option<String> {
    let id = serde_json_from(upload_answer)?.get("data")?.get("id")?.as_str()?.to_string();
    (!id.is_empty() && id.len() <= 200 && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | '_' | '-')))
        .then_some(id)
}

/// Whether an analysis's answer says it is done.
pub(crate) fn analysis_done(status: u16, body: &str) -> bool {
    status == 200
        && serde_json_from(body)
            .and_then(|j| j.get("data")?.get("attributes")?.get("status")?.as_str().map(|s| s == "completed"))
            .unwrap_or(false)
}

/// Ask how the analysis `id` is going: the HTTP status and the body.
pub(crate) fn fetch_analysis(id: &str, key: &str) -> Result<(u16, String), String> {
    if !key_shaped(key) {
        return Err("the API key is not letters and digits".into());
    }
    curl(
        &format!("url = \"{API}/analyses/{id}\"\nheader = \"x-apikey: {key}\"\nheader = \"accept: application/json\"\n"),
        &[],
        30,
    )
}

/// Ask VirusTotal about the key itself — whose it is, and how much of its
/// allowance is used: the HTTP status and the body. This is how a key is found
/// to be valid without looking anything up with it.
pub(crate) fn fetch_account(key: &str) -> Result<(u16, String), String> {
    if !key_shaped(key) {
        return Err("the API key is not letters and digits".into());
    }
    curl(
        &format!("url = \"{API}/users/{key}\"\nheader = \"x-apikey: {key}\"\nheader = \"accept: application/json\"\n"),
        &[],
        20,
    )
}

/// How many questions the key has asked today and how many it may: read out of
/// the account's answer, when it says.
pub(crate) fn daily_allowance(account_answer: &str) -> Option<(u64, u64)> {
    let json = serde_json_from(account_answer)?;
    let daily = json.get("data")?.get("attributes")?.get("quotas")?.get("api_requests_daily")?;
    Some((daily.get("used")?.as_u64()?, daily.get("allowed")?.as_u64()?))
}
