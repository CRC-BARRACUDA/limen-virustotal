//! What the module is expected to do, in the language of what it is for.
//!
//! Nothing here goes to VirusTotal: the vault, the request and the browser are
//! stand-ins, and the answers are written out below in the shape VirusTotal's
//! API documents. That tests everything this module does with an answer, and
//! not that VirusTotal still answers that way.

use std::cell::RefCell;

use crate::*;

mod i18n;
mod files;
mod gate;
mod indicators;
mod lookups;

pub(crate) const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub(crate) const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// The world, without the world.
pub(crate) struct Fake {
    pub key: RefCell<Option<String>>,
    /// What the vault says when it would not be opened.
    pub locked: Option<&'static str>,
    /// What it says when there is none and none was created.
    pub no_vault: Option<&'static str>,
    /// What VirusTotal answers when asked whose key this is.
    pub account_answer: Result<(u16, String), String>,
    pub accounts_asked: RefCell<u32>,
    /// What VirusTotal answers.
    pub answer: Result<(u16, String), String>,
    /// What was asked of it: the API path and the key used.
    pub asked: RefCell<Vec<(String, String)>>,
    pub opened: RefCell<Vec<String>>,
    /// What VirusTotal answers to an upload, and the paths that were sent.
    pub upload_answer: Result<(u16, String), String>,
    pub uploaded: RefCell<Vec<String>>,
    /// What it says each time it is asked how the analysis is going — the last
    /// one again once they run out — and how long was waited between.
    pub analysis_answers: RefCell<Vec<(u16, String)>>,
    pub analyses_asked: RefCell<Vec<String>>,
    pub paused: RefCell<Vec<u64>>,
}

impl Fake {
    pub(crate) fn answering(status: u16, body: &str) -> Fake {
        Fake {
            key: RefCell::new(Some(KEY.to_string())),
            locked: None,
            no_vault: None,
            account_answer: Ok((200, ACCOUNT.to_string())),
            accounts_asked: RefCell::new(0),
            answer: Ok((status, body.to_string())),
            asked: RefCell::new(Vec::new()),
            opened: RefCell::new(Vec::new()),
            upload_answer: Ok((200, r#"{"data":{"type":"analysis","id":"YWJjOjE3MDA="}}"#.to_string())),
            uploaded: RefCell::new(Vec::new()),
            analysis_answers: RefCell::new(vec![(200, QUEUED.to_string())]),
            analyses_asked: RefCell::new(Vec::new()),
            paused: RefCell::new(Vec::new()),
        }
    }

    pub(crate) fn without_key() -> Fake {
        let fake = Fake::answering(200, FILE_ANSWER);
        *fake.key.borrow_mut() = None;
        fake
    }
}

impl World for Fake {
    fn key(&self) -> Result<Option<String>, NoVault> {
        if let Some(why) = self.no_vault {
            return Err(NoVault::Missing(why.to_string()));
        }
        match self.locked {
            Some(why) => Err(NoVault::Locked(why.to_string())),
            None => Ok(self.key.borrow().clone()),
        }
    }
    fn keep_key(&self, key: &str) -> Result<(), String> {
        if let Some(why) = self.no_vault.or(self.locked) {
            return Err(why.to_string());
        }
        *self.key.borrow_mut() = Some(key.to_string());
        Ok(())
    }
    fn forget_key(&self) -> Result<bool, String> {
        Ok(self.key.borrow_mut().take().is_some())
    }
    fn account(&self, key: &str) -> Result<(u16, String), String> {
        assert_eq!(Some(key), self.key.borrow().as_deref(), "the key asked about is not the vault's");
        *self.accounts_asked.borrow_mut() += 1;
        self.account_answer.clone()
    }
    fn fetch(&self, indicator: &Indicator, key: &str) -> Result<(u16, String), String> {
        self.asked.borrow_mut().push((indicator.api_path(), key.to_string()));
        self.answer.clone()
    }
    fn upload(&self, file: &LocalFile, key: &str) -> Result<(u16, String), String> {
        assert_eq!(key, self.key.borrow().as_deref().unwrap_or(""), "the upload used another key than the vault's");
        self.uploaded.borrow_mut().push(file.path.clone());
        self.upload_answer.clone()
    }
    fn analysis(&self, id: &str, _key: &str) -> Result<(u16, String), String> {
        self.analyses_asked.borrow_mut().push(id.to_string());
        let mut answers = self.analysis_answers.borrow_mut();
        Ok(if answers.len() > 1 { answers.remove(0) } else { answers[0].clone() })
    }
    fn pause(&self, seconds: u64) {
        self.paused.borrow_mut().push(seconds);
    }
    fn open(&self, url: &str) {
        self.opened.borrow_mut().push(url.to_string());
    }
}

/// A file VirusTotal knows as malware: two engines flag it, one calls it
/// suspicious, the rest do not, and three did not answer.
pub(crate) const FILE_ANSWER: &str = r#"{
  "data": { "type": "file", "id": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "attributes": {
    "meaningful_name": "eicar.com",
    "type_description": "Text",
    "size": 68,
    "md5": "44d88612fea8a8f36de82e1278abb02f",
    "sha1": "3395856ce81f2b7382dee72602f798b642f14140",
    "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    "first_submission_date": 1148301722,
    "last_submission_date": 1700000000,
    "last_analysis_date": 1700003600,
    "times_submitted": 1234567,
    "reputation": -42,
    "tags": ["text", "eicar"],
    "popular_threat_classification": { "suggested_threat_label": "virus.eicar/test" },
    "last_analysis_stats": { "malicious": 2, "suspicious": 1, "harmless": 0, "undetected": 60,
                             "timeout": 1, "confirmed-timeout": 0, "failure": 1, "type-unsupported": 1 },
    "last_analysis_results": {
      "Zeta":   { "category": "suspicious", "engine_name": "Zeta", "result": "Heur.Test" },
      "Kaspersky": { "category": "malicious", "engine_name": "Kaspersky", "result": "EICAR-Test-File" },
      "bitdefender": { "category": "malicious", "engine_name": "BitDefender", "result": "EICAR-Test-File (not a virus)" },
      "Quiet":  { "category": "undetected", "engine_name": "Quiet", "result": null },
      "Slow":   { "category": "timeout", "engine_name": "Slow", "result": null }
    }
  } }
}"#;

/// A URL nothing flags, that leads somewhere other than it says.
pub(crate) const URL_ANSWER: &str = r#"{
  "data": { "type": "url", "attributes": {
    "title": "Sign in",
    "last_final_url": "https://landing.example.net/login",
    "first_submission_date": 1700000000,
    "last_analysis_date": 1700003600,
    "times_submitted": 3,
    "reputation": 0,
    "categories": { "Forcepoint ThreatSeeker": "phishing", "Sophos": "phishing", "Webroot": "Malware Sites" },
    "last_analysis_stats": { "malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 20, "timeout": 0 },
    "last_analysis_results": { "Quiet": { "category": "harmless", "engine_name": "Quiet", "result": "clean" } }
  } }
}"#;

/// An address one engine calls suspicious.
pub(crate) const IP_ANSWER: &str = r#"{
  "data": { "type": "ip_address", "attributes": {
    "country": "NL", "as_owner": "Example Hosting B.V.", "asn": 64500, "network": "203.0.113.0/24",
    "reputation": -3, "last_analysis_date": 1700003600,
    "last_analysis_stats": { "malicious": 0, "suspicious": 1, "harmless": 60, "undetected": 30, "timeout": 0 },
    "last_analysis_results": { "Wary": { "category": "suspicious", "engine_name": "Wary", "result": "suspicious" } }
  } }
}"#;

/// A domain VirusTotal has and nobody has looked at.
pub(crate) const DOMAIN_ANSWER: &str = r#"{
  "data": { "type": "domain", "attributes": {
    "registrar": "Example Registrar, Inc.", "creation_date": 1262304000,
    "last_analysis_stats": { "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "timeout": 0 },
    "last_analysis_results": {}
  } }
}"#;

pub(crate) const NOT_FOUND: &str = r#"{ "error": { "code": "NotFoundError", "message": "File not found" } }"#;

/// What VirusTotal says about a key it accepts: 12 of 500 used today.
pub(crate) const ACCOUNT: &str = r#"{"data":{"type":"user","attributes":{"quotas":{"api_requests_daily":{"used":12,"allowed":500}}}}}"#;

/// The module as it is once it has been opened in `world`.
pub(crate) fn opened(world: &Fake) -> VirusTotal {
    let mut m = VirusTotal::default();
    m.enter(world);
    m
}

pub(crate) const QUEUED: &str = r#"{"data":{"type":"analysis","attributes":{"status":"queued"}}}"#;
pub(crate) const COMPLETED: &str = r#"{"data":{"type":"analysis","attributes":{"status":"completed"}}}"#;
