//! The module itself: what it remembers between calls, and which method goes
//! where.
//!
//! Everything that reaches outside — the vault, VirusTotal, the browser — goes
//! through [`World`], so the same code runs against the real ones and against
//! the stand-ins a test gives it.
//!
//! The screen is decided by one thing: what is known about the API key. Opening
//! the module finds that out — is the vault open, is there a key in it, does
//! VirusTotal accept it — and only a key that was accepted leads to the form.

use std::time::{Duration, Instant};

use crate::*;

pub(crate) const CAP: &str = "osint.reputation";

/// The name of the API key in this module's compartment of the vault.
pub(crate) const KEY_NAME: &str = "api_key";

/// The SHA-256 of the EICAR test file: the one file every antivirus knows, and
/// so the one lookup that is sure to have an answer. Used to try a key out
/// when asking about the key itself did not settle it.
const KNOWN_FILE: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// How long an accepted key is taken as still accepted. Opening the module
/// checks the key; switching to its tab and back within this long does not ask
/// VirusTotal the same thing again.
const FRESH: Duration = Duration::from_secs(60);

/// Why the vault did not answer.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum NoVault {
    /// It is there and stayed locked. In Limen's words.
    Locked(String),
    /// There is none: it was never created, and was not created now.
    Missing(String),
}

/// What the module reaches outside itself for.
pub(crate) trait World {
    /// The API key from the vault: `Ok(None)` when none is kept.
    ///
    /// Asking is what brings Limen's own window up, and this waits for it: the
    /// unlock window for a locked vault, the one that creates a vault when
    /// there is none yet. An error when that window was turned down.
    fn key(&self) -> Result<Option<String>, NoVault>;
    fn keep_key(&self, key: &str) -> Result<(), String>;
    /// Remove the key; whether there was one.
    fn forget_key(&self) -> Result<bool, String>;
    /// Ask VirusTotal whose key this is: the HTTP status and the body.
    fn account(&self, key: &str) -> Result<(u16, String), String>;
    /// Ask VirusTotal about an indicator: the HTTP status and the body.
    fn fetch(&self, indicator: &Indicator, key: &str) -> Result<(u16, String), String>;
    /// Send a file to VirusTotal for analysis: the HTTP status and the body.
    fn upload(&self, file: &LocalFile, key: &str) -> Result<(u16, String), String>;
    /// Ask how an analysis is going: the HTTP status and the body.
    fn analysis(&self, id: &str, key: &str) -> Result<(u16, String), String>;
    /// Wait before asking again.
    fn pause(&self, seconds: u64);
    /// Open a page in the browser.
    fn open(&self, url: &str);
}

/// The real one: Limen's vault, the system's curl, the user's browser.
pub(crate) struct Real<'a>(pub &'a Host);

impl World for Real<'_> {
    fn key(&self) -> Result<Option<String>, NoVault> {
        self.0.secret_get(KEY_NAME).map_err(|e| {
            if e.code == rpc::VAULT_MISSING { NoVault::Missing(e.message) } else { NoVault::Locked(e.message) }
        })
    }
    fn keep_key(&self, key: &str) -> Result<(), String> {
        self.0.secret_set(KEY_NAME, key).map_err(|e| e.message)
    }
    fn forget_key(&self) -> Result<bool, String> {
        self.0.secret_delete(KEY_NAME).map_err(|e| e.message)
    }
    fn account(&self, key: &str) -> Result<(u16, String), String> {
        vt::fetch_account(key)
    }
    fn fetch(&self, indicator: &Indicator, key: &str) -> Result<(u16, String), String> {
        vt::fetch(indicator, key)
    }
    fn upload(&self, file: &LocalFile, key: &str) -> Result<(u16, String), String> {
        vt::upload(file, key)
    }
    fn analysis(&self, id: &str, key: &str) -> Result<(u16, String), String> {
        vt::fetch_analysis(id, key)
    }
    fn pause(&self, seconds: u64) {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
    }
    fn open(&self, url: &str) {
        self.0.open("url", url);
    }
}

/// What is known about the API key — which is what decides the screen.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) enum KeyState {
    /// Nothing yet: the module has not been opened.
    #[default]
    Unchecked,
    /// The vault stayed locked, so whether there is a key is not known. Why.
    Locked(String),
    /// Limen has no vault yet, and one was not created when it offered to.
    NoVault(String),
    /// The vault is open and holds no key.
    Missing,
    /// There is a key, and VirusTotal refuses it.
    Refused,
    /// There is a key, and VirusTotal could not be asked about it. Why.
    Unverified(String),
    /// VirusTotal accepts the key — with how much of today's allowance is used
    /// and how much there is, when it said.
    Accepted(Option<(u64, u64)>),
}

/// What the last question came to.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Outcome {
    Report(Report),
    /// No report, and why — with what was asked about.
    Failed(Indicator, Failure),
    /// What was given is not a hash, a URL, a domain or an IP address.
    NotAnIndicator,
    /// The file was sent and its engines are at work: the analysis's id, and
    /// how many times it has been asked about. The screen asks again by itself.
    Analysing { id: String, polls: u32 },
    /// The file was sent, and the analysis was still not done after as long as
    /// the screen waits. It is asked about again by hand.
    Uploaded,
}

/// What the form is asking about — the choice it opens with, and the one
/// field it then shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Source {
    /// A hash, a URL, a domain or an IP address, typed or pasted.
    #[default]
    Indicator,
    /// A file on this machine.
    File,
}

impl Source {
    pub(crate) const ALL: [Source; 2] = [Source::Indicator, Source::File];

    pub(crate) fn key(self) -> &'static str {
        match self {
            Source::Indicator => "source.indicator",
            Source::File => "source.file",
        }
    }

    /// The source a dropdown's answer names. An option is its own value, so a
    /// person reading Ukrainian sends Ukrainian back.
    pub(crate) fn parse(answer: &str) -> Option<Source> {
        let answer = answer.trim();
        Source::ALL.into_iter().find(|s| {
            s.key().trim_start_matches("source.").eq_ignore_ascii_case(answer)
                || ["en", "uk"].iter().any(|lang| catalog().tr(lang, s.key()) == answer)
        })
    }
}

#[derive(Default)]
pub(crate) struct VirusTotal {
    /// What is known about the API key: it decides the screen.
    pub(crate) key_state: KeyState,
    /// When the key was last accepted, so that it is not asked about again at
    /// once.
    accepted_at: Option<Instant>,
    /// Which of the two the form is asking for.
    pub(crate) source: Source,
    /// What is in the form.
    pub(crate) asked: String,
    /// The file the form names, and — once it has been read — what it is.
    pub(crate) file_path: String,
    pub(crate) file: Option<LocalFile>,
    pub(crate) outcome: Option<Outcome>,
    /// How many keys have been taken from the form. The key field's id carries
    /// it, so that each time a key is kept the form gets a *new* field: Limen
    /// remembers what was typed into a field by its id, and a field that kept
    /// its id would go on showing — and re-sending — the key just saved.
    pub(crate) key_fields: u32,
}

/// What a question to VirusTotal taught about the key it was asked with.
fn key_state_after(failure: Option<&Failure>, was: &KeyState) -> KeyState {
    match failure {
        Some(Failure::BadKey) => KeyState::Refused,
        // The request never got there: nothing was learnt about the key.
        Some(Failure::Other(_)) => was.clone(),
        // An answer of any other kind — a report, "never seen", "allowance
        // used up" — is an answer to an accepted key.
        _ => match was {
            KeyState::Accepted(allowance) => KeyState::Accepted(*allowance),
            _ => KeyState::Accepted(None),
        },
    }
}

impl VirusTotal {
    /// Find out what the key is good for: is the vault open, is there a key in
    /// it, does VirusTotal accept it. What opening the module does, every time
    /// — and what decides which screen is shown.
    pub(crate) fn enter(&mut self, world: &dyn World) {
        // Just accepted: not asked about again at once.
        if matches!(self.key_state, KeyState::Accepted(_)) && self.accepted_at.is_some_and(|at| at.elapsed() < FRESH) {
            return;
        }
        self.check_key(world);
    }

    /// The same, without the benefit of the doubt: asked for by a button.
    pub(crate) fn check_key(&mut self, world: &dyn World) {
        self.accepted_at = None;
        self.key_state = match world.key() {
            // Asking is what brings Limen's window up — to unlock the vault, or
            // to create one when there is none. These are the answers when
            // that window was turned down.
            Err(NoVault::Locked(why)) => KeyState::Locked(why),
            Err(NoVault::Missing(why)) => KeyState::NoVault(why),
            Ok(None) => KeyState::Missing,
            Ok(Some(key)) if key.trim().is_empty() => KeyState::Missing,
            Ok(Some(key)) => match world.account(key.trim()) {
                Ok((200, body)) => KeyState::Accepted(daily_allowance(&body)),
                Ok((401, _)) => KeyState::Refused,
                Err(why) => KeyState::Unverified(why),
                // Any other answer is about that question, not about the key —
                // an account that may not be read, say. So the key is tried on
                // the thing it is for: a lookup of a file everybody has.
                Ok(_) => match world.fetch(&Indicator::File(KNOWN_FILE.to_string()), key.trim()) {
                    Ok((200 | 404 | 429, _)) => KeyState::Accepted(None),
                    Ok((401, _)) => KeyState::Refused,
                    Ok((status, _)) => KeyState::Unverified(format!("HTTP {status}")),
                    Err(why) => KeyState::Unverified(why),
                },
            },
        };
        if matches!(self.key_state, KeyState::Accepted(_)) {
            self.accepted_at = Some(Instant::now());
        }
    }

    /// The key from the vault, for a question — or nothing, with the state
    /// saying why: the screen that follows is the one that deals with it.
    fn key_for(&mut self, world: &dyn World) -> Option<String> {
        match world.key() {
            Ok(Some(key)) if !key.trim().is_empty() => Some(key.trim().to_string()),
            Ok(_) => {
                self.key_state = KeyState::Missing;
                None
            }
            Err(NoVault::Locked(why)) => {
                self.key_state = KeyState::Locked(why);
                None
            }
            Err(NoVault::Missing(why)) => {
                self.key_state = KeyState::NoVault(why);
                None
            }
        }
    }

    /// Ask VirusTotal about `given`, and learn from the answer what the key is
    /// good for. `None` when there was no key to ask with.
    fn ask(&mut self, world: &dyn World, given: &str) -> Option<Outcome> {
        let Some(indicator) = indicator::read(given) else {
            return Some(Outcome::NotAnIndicator);
        };
        let key = self.key_for(world)?;
        let outcome = match world.fetch(&indicator, &key) {
            Ok((status, body)) => match read_answer(&indicator, status, &body) {
                Ok(report) => Outcome::Report(report),
                Err(failure) => Outcome::Failed(indicator, failure),
            },
            Err(e) => Outcome::Failed(indicator, Failure::Other(e)),
        };
        let failure = match &outcome {
            Outcome::Failed(_, failure) => Some(failure),
            _ => None,
        };
        self.key_state = key_state_after(failure, &self.key_state);
        Some(outcome)
    }

    /// The id of the key field as the form has it now.
    pub(crate) fn key_field(&self) -> String {
        format!("key{}", self.key_fields)
    }

    /// The key typed into the form, if one was: under the field's current id,
    /// or plain `key` from a caller that is not the form.
    fn typed_key(&self, params: &Value) -> String {
        [self.key_field().as_str(), "key"]
            .iter()
            .find_map(|k| params.get(*k).and_then(Value::as_str))
            .unwrap_or("")
            .trim()
            .to_string()
    }

    /// Keep the key typed into the form in the vault, and find out at once
    /// whether VirusTotal accepts it — which is what decides the next screen.
    pub(crate) fn save_key(&mut self, params: &Value, world: &dyn World, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let key = self.typed_key(params);
        if key.is_empty() {
            return notice(self.view(lang), "warning", t("key.nothing_typed"));
        }
        if !key_shaped(&key) {
            return notice(self.view(lang), "error", t("key.not_a_key"));
        }
        if let Err(e) = world.keep_key(&key) {
            return notice(self.view(lang), "error", format!("{} {e}", t("key.not_kept")));
        }
        // A fresh field: the one the key was typed into is not shown again.
        self.key_fields += 1;
        self.check_key(world);
        let (level, said) = match self.key_state {
            KeyState::Accepted(_) => ("ok", t("key.kept")),
            KeyState::Refused => ("error", t("gate.refused")),
            _ => ("warning", t("key.kept_unverified")),
        };
        notice(self.view(lang), level, said)
    }

    pub(crate) fn forget_key(&mut self, world: &dyn World, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        match world.forget_key() {
            Ok(was) => {
                self.key_state = KeyState::Missing;
                self.accepted_at = None;
                self.outcome = None;
                notice(self.view(lang), "ok", t(if was { "key.forgotten" } else { "key.none_to_forget" }))
            }
            Err(e) => notice(self.view(lang), "error", e),
        }
    }

    /// Take in whatever of the form a call carried. A field that did not come
    /// with it is left as it was: a dropdown that changed reports itself, not
    /// necessarily the fields beside it.
    fn read_form(&mut self, params: &Value) {
        let field = |k: &str| params.get(k).and_then(Value::as_str).map(|s| s.trim().to_string());
        if let Some(source) = field("source").as_deref().and_then(Source::parse) {
            self.source = source;
        }
        if let Some(asked) = field("indicator") {
            self.asked = asked;
        }
        if let Some(path) = field("file") {
            self.file_path = path;
        }
    }

    /// The source was changed: show the field that goes with it. What was
    /// found belonged to the other one and goes; what was typed stays.
    pub(crate) fn choose_source(&mut self, params: &Value, lang: &str) -> Value {
        self.read_form(params);
        self.outcome = None;
        self.file = None;
        self.view(lang)
    }

    /// What the form is asking about, as an indicator's text: what was typed,
    /// or the hash of the file chosen. `Err` is the notice to show instead.
    fn asked_now(&mut self, lang: &str) -> Result<String, Value> {
        if self.source != Source::File {
            return Ok(self.asked.clone());
        }
        if self.file_path.is_empty() {
            return Ok(String::new());
        }
        // A file is asked about by its hash, worked out here.
        match local_file(&self.file_path) {
            Ok(file) => {
                let hash = file.sha256.clone();
                self.file = Some(file);
                Ok(hash)
            }
            Err(e) => Err(notice(self.view(lang), "error", e)),
        }
    }

    /// Ask about what the form holds.
    pub(crate) fn lookup(&mut self, params: &Value, world: &dyn World, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        self.read_form(params);
        self.outcome = None;
        self.file = None;
        let asked = match self.asked_now(lang) {
            Ok(asked) => asked,
            Err(view) => return view,
        };
        if asked.is_empty() {
            return notice(self.view(lang), "warning", t("ui.nothing"));
        }
        self.outcome = self.ask(world, &asked);
        self.view(lang)
    }

    /// Send the file in the form to VirusTotal, for its engines to analyse.
    ///
    /// The one action here that sends more than a question: the file itself
    /// goes, and what is sent stays with VirusTotal and those it shares with.
    /// The button that leads here asks first, and says so.
    pub(crate) fn upload(&mut self, params: &Value, world: &dyn World, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        self.read_form(params);
        // Sending is about a file, whichever the form was set to.
        self.source = Source::File;
        self.outcome = None;
        self.file = None;
        if self.file_path.is_empty() {
            return notice(self.view(lang), "warning", t("upload.no_file"));
        }
        let file = match local_file(&self.file_path) {
            Ok(file) => file,
            Err(e) => return notice(self.view(lang), "error", e),
        };
        self.file = Some(file.clone());
        let indicator = Indicator::File(file.sha256.clone());
        let Some(key) = self.key_for(world) else {
            return self.view(lang);
        };
        let failed = |failure: Failure| Outcome::Failed(indicator.clone(), failure);
        let outcome = match world.upload(&file, &key) {
            // Taken: VirusTotal answers with the analysis it has queued.
            Ok((200, body)) => match analysis_id(&body) {
                Some(id) => Outcome::Analysing { id, polls: 0 },
                None => Outcome::Uploaded,
            },
            Ok((401, _)) => failed(Failure::BadKey),
            Ok((429, _)) => failed(Failure::Quota),
            Ok((status, body)) => {
                let said = serde_json::from_str::<Value>(&body)
                    .ok()
                    .and_then(|j| j.get("error")?.get("message")?.as_str().map(str::to_string))
                    .unwrap_or_default();
                failed(Failure::Other(format!("HTTP {status} {said}").trim().to_string()))
            }
            Err(e) => failed(Failure::Other(e)),
        };
        let failure = match &outcome {
            Outcome::Failed(_, failure) => Some(failure),
            _ => None,
        };
        self.key_state = key_state_after(failure, &self.key_state);
        self.outcome = Some(outcome);
        self.view(lang)
    }

    /// One turn of waiting for the engines: pause, ask how the analysis is
    /// going, and — once it is done — read the file's report.
    ///
    /// The screen calls this by itself for as long as the answer is "not yet",
    /// up to [`POLLS`] times; after that it stops asking and says how to.
    pub(crate) fn wait(&mut self, world: &dyn World, lang: &str) -> Value {
        let (Some(Outcome::Analysing { id, polls }), Some(file)) = (self.outcome.clone(), self.file.clone()) else {
            // Nothing is being waited for: the screen as it is.
            return self.view(lang);
        };
        let Some(key) = self.key_for(world) else {
            self.outcome = None;
            return self.view(lang);
        };
        world.pause(POLL_SECONDS);
        let done = match world.analysis(&id, &key) {
            Ok((status, body)) => analysis_done(status, &body),
            // A question that did not get through is a turn spent, not the end.
            Err(_) => false,
        };
        if done {
            // Done, and the report not there yet: it follows within moments.
            match self.ask(world, &file.sha256) {
                Some(Outcome::Failed(_, Failure::NotKnown | Failure::Quota)) => {}
                outcome => {
                    self.outcome = outcome;
                    return self.view(lang);
                }
            }
        }
        self.outcome = Some(if polls + 1 >= POLLS { Outcome::Uploaded } else { Outcome::Analysing { id, polls: polls + 1 } });
        self.view(lang)
    }

    /// Its page on VirusTotal, in the browser. Needs no key.
    pub(crate) fn open(&mut self, params: &Value, world: &dyn World, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        self.read_form(params);
        let asked = match self.asked_now(lang) {
            Ok(asked) => asked,
            Err(view) => return view,
        };
        match indicator::read(&asked) {
            Some(indicator) => {
                world.open(&indicator.page());
                notice(self.view(lang), "ok", t("notice.opened"))
            }
            None if asked.is_empty() => notice(self.view(lang), "warning", t("ui.nothing")),
            None => {
                self.outcome = Some(Outcome::NotAnIndicator);
                self.view(lang)
            }
        }
    }

    /// What another module is asking about. `hash` is what the capability has
    /// always called it; an indicator of any kind is taken under it, and under
    /// `indicator`, `url`, `domain` or `ip`.
    fn asked_by(params: &Value) -> Option<String> {
        ["indicator", "hash", "url", "domain", "ip"]
            .iter()
            .find_map(|k| params.get(*k).and_then(Value::as_str))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// The capability's question, answered as a screen for the asker to show.
    pub(crate) fn check(&mut self, params: &Value, world: &dyn World, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let Some(given) = Self::asked_by(params) else {
            // Asked with nothing to ask about — a menu that sent a row number
            // and not the row. Said, rather than answered with an empty screen
            // that reads as "nothing found".
            return window(t("ui.title"), vec![step(t("result.nothing_given"), "warning")]);
        };
        self.source = Source::Indicator;
        self.file = None;
        self.asked = given.clone();
        self.outcome = self.ask(world, &given);
        self.view(lang)
    }

    /// The capability's question, answered as data.
    ///
    /// `known: false` when VirusTotal has never seen it — an answer, and not
    /// the same as a clean one. Everything else that stops a report is an
    /// error saying which: no key, a refused key, a used-up allowance.
    pub(crate) fn reputation(&mut self, params: &Value, world: &dyn World) -> Result<Value, RpcError> {
        let invalid = |m: &str| RpcError::new(rpc::INVALID_PARAMS, m);
        let given = Self::asked_by(params).ok_or_else(|| invalid("`indicator` is a hash, a URL, a domain or an IP address"))?;
        let failed = |m: String| RpcError::new(rpc::MODULE_ERROR, m);
        let Some(outcome) = self.ask(world, &given) else {
            return Err(failed(match &self.key_state {
                KeyState::Locked(why) => format!("Limen's vault stayed locked: {why}"),
                KeyState::NoVault(why) => format!("Limen has no vault to keep the API key in: {why}"),
                _ => "no VirusTotal API key is kept: save one on the module's own screen".into(),
            }));
        };
        match outcome {
            Outcome::NotAnIndicator => Err(invalid("`indicator` is not a hash, a URL, a domain or an IP address")),
            Outcome::Failed(indicator, Failure::NotKnown) => Ok(json!({
                "known": false,
                "kind": indicator.kind(),
                "indicator": indicator.value(),
                "link": indicator.page(),
            })),
            Outcome::Failed(_, Failure::BadKey) => Err(failed("VirusTotal refused the API key".into())),
            Outcome::Failed(_, Failure::Quota) => Err(failed("the API key's allowance is used up for now".into())),
            Outcome::Failed(_, Failure::Other(why)) => Err(failed(why)),
            // Asking never uploads, so it never answers with either of these.
            Outcome::Analysing { .. } | Outcome::Uploaded => Err(failed("no answer".into())),
            Outcome::Report(r) => {
                let mut facts = json!({});
                for (key, value) in &r.facts {
                    facts[key.trim_start_matches("fact.")] = json!(value);
                }
                Ok(json!({
                    "known": true,
                    "kind": r.indicator.kind(),
                    "indicator": r.indicator.value(),
                    "verdict": r.verdict().word(),
                    "malicious": r.votes.malicious,
                    "suspicious": r.votes.suspicious,
                    "harmless": r.votes.harmless,
                    "undetected": r.votes.undetected,
                    "engines": r.votes.total(),
                    "facts": facts,
                    "detections": r.detections.iter().map(|d| json!({
                        "engine": d.engine, "category": d.category, "name": d.name,
                    })).collect::<Vec<_>>(),
                    "link": r.indicator.page(),
                }))
            }
        }
    }
}

impl Handler for VirusTotal {
    fn capabilities(&self) -> Vec<String> {
        vec![CAP.into()]
    }

    fn invoke(&mut self, _cap: &str, method: &str, params: Value, host: &Host) -> Result<Value, RpcError> {
        let world = Real(host);
        let lang = host.locale();
        match method {
            // Opening the module: the vault, the key, and whether it is good.
            "ui" => {
                self.enter(&world);
                Ok(self.view(&lang))
            }
            // The same, asked for: "Unlock", "Check again".
            "check_key" => {
                self.check_key(&world);
                Ok(self.view(&lang))
            }
            "save_key" => Ok(self.save_key(&params, &world, &lang)),
            "forget_key" => Ok(self.forget_key(&world, &lang)),
            "source" => Ok(self.choose_source(&params, &lang)),
            "lookup" => Ok(self.lookup(&params, &world, &lang)),
            "open" => Ok(self.open(&params, &world, &lang)),
            "upload" => Ok(self.upload(&params, &world, &lang)),
            "wait" => Ok(self.wait(&world, &lang)),
            // For other modules. `check_hash` is the name the capability has
            // always had; `check` is the same thing by a truer one.
            "check_hash" | "check" => Ok(self.check(&params, &world, &lang)),
            "reputation" => self.reputation(&params, &world),
            other => Err(RpcError::new(rpc::METHOD_NOT_FOUND, format!("virustotal has no method {other}"))),
        }
    }
}
