//! The one screen: what to ask about, the key to ask with, and the answer.

use crate::*;

impl VirusTotal {
    /// The screen. Which one is decided by what is known about the key: the
    /// form is shown only for a key VirusTotal has accepted, and everything
    /// short of that is a screen about getting there.
    pub(crate) fn view(&self, lang: &str) -> Value {
        match &self.key_state {
            KeyState::Accepted(allowance) => self.form(*allowance, lang),
            state => self.gate(state, lang),
        }
    }

    /// The field a key is typed into: masked, and never shown back.
    fn key_input(&self, lang: &str) -> limen_sdk_rust::ui::Widget {
        let t = |k: &str| catalog().tr(lang, k);
        text(self.key_field()).label(t("key.label")).placeholder(t("key.hint")).password()
    }

    /// Before the form: what stands between the user and it, and the one thing
    /// to do about it.
    fn gate(&self, state: &KeyState, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let mut widgets = vec![label(t("ui.title")).heading()];
        let save = || button(t("key.save"), CAP, "save_key").primary();
        match state {
            // Never reached by opening the module, which checks first; shown
            // if the screen is drawn without that.
            KeyState::Unchecked => {
                widgets.push(label(t("gate.unchecked")).weak());
                widgets.push(row(vec![button(t("gate.check"), CAP, "check_key").primary()]));
            }
            KeyState::Locked(why) => {
                widgets.push(step(t("gate.locked"), "warning"));
                widgets.push(label(why).weak());
                widgets.push(label(t("gate.locked_hint")).weak());
                widgets.push(row(vec![button(t("gate.unlock"), CAP, "check_key").primary()]));
            }
            // No vault at all: the key has nowhere to be kept. Limen offers to
            // create one when it is asked — which the button does again.
            KeyState::NoVault(why) => {
                widgets.push(step(t("gate.no_vault"), "warning"));
                widgets.push(label(why).weak());
                widgets.push(label(t("gate.no_vault_hint")).weak());
                widgets.push(row(vec![button(t("gate.create_vault"), CAP, "check_key").primary()]));
            }
            // Only a field and a button: there is nothing else to do yet.
            KeyState::Missing => {
                widgets.push(label(t("gate.missing")).weak());
                widgets.push(self.key_input(lang));
                widgets.push(row(vec![save()]));
            }
            KeyState::Refused => {
                widgets.push(step(t("gate.refused"), "error"));
                widgets.push(label(t("gate.refused_hint")).weak());
                widgets.push(self.key_input(lang));
                widgets.push(row(vec![save()]));
            }
            KeyState::Unverified(why) => {
                widgets.push(step(t("gate.unverified"), "warning"));
                widgets.push(label(why).weak());
                widgets.push(row(vec![button(t("gate.check"), CAP, "check_key").primary()]));
                widgets.push(separator());
                widgets.push(self.key_input(lang));
                widgets.push(row(vec![button(t("key.change"), CAP, "save_key")]));
            }
            KeyState::Accepted(_) => {}
        }
        window(t("ui.title"), widgets)
    }

    /// The form — for a key that was accepted — what was found, and under it
    /// the key: that it is good, and a field to change it.
    fn form(&self, allowance: Option<(u64, u64)>, lang: &str) -> Value {
        let t = |k: &str| catalog().tr(lang, k);
        let mut widgets = vec![
            label(t("ui.title")).heading(),
            label(t("ui.subtitle")).weak(),
            // What to ask about, then the one field that goes with the answer.
            select("source", Source::ALL.iter().map(|k| t(k.key())).collect())
                .label(t("ui.source"))
                .default(t(self.source.key()))
                .on_change(CAP, "source"),
        ];
        let open = button(t("ui.open"), CAP, "open");
        match self.source {
            Source::Indicator => {
                widgets.push(
                    text("indicator").label(t("ui.indicator")).placeholder(t("ui.indicator_hint")).default(self.asked.clone()),
                );
                widgets.push(row(vec![button(t("ui.lookup"), CAP, "lookup").primary(), open]));
            }
            Source::File => {
                widgets.push(file("file").label(t("ui.file")).browse(t("ui.browse")).default(self.file_path.clone()));
                widgets.push(label(t("ui.file_hint")).weak());
                widgets.push(row(vec![
                    // By its hash: the file is not sent.
                    button(t("ui.lookup"), CAP, "lookup").primary(),
                    // Sends the file itself, for the engines to look at. It
                    // asks first, and says what sending means.
                    button(t("upload.button"), CAP, "upload").confirm_labelled(
                        &t("upload.confirm_title"),
                        &t("upload.confirm_subject"),
                        &t("upload.confirm_yes"),
                        &t("upload.confirm_no"),
                    ),
                    open,
                ]));
            }
        }

        if let Some(outcome) = &self.outcome {
            widgets.push(separator());
            self.found(&mut widgets, outcome, lang);
        }

        // The key, last: that it is good, how much of today's allowance is
        // left, and a field to change it.
        widgets.push(separator());
        widgets.push(
            label(match allowance {
                Some((used, allowed)) => {
                    t("key.accepted_with").replace("{used}", &used.to_string()).replace("{allowed}", &allowed.to_string())
                }
                None => t("key.accepted"),
            })
            .weak(),
        );
        widgets.push(self.key_input(lang));
        widgets.push(row(vec![
            button(t("key.change"), CAP, "save_key"),
            button(t("key.forget"), CAP, "forget_key").confirm(&t("key.forget_title"), &t("key.forget_subject")),
        ]));

        let mut view = window(t("ui.title"), widgets);
        // While the engines are at work the screen asks again by itself: each
        // answer of "not yet" carries the next question, and the first answer
        // that is anything else ends it.
        if matches!(self.outcome, Some(Outcome::Analysing { .. })) {
            view["auto"] = json!({ "capability": CAP, "method": "wait", "args": {} });
        }
        view
    }

    /// What the last question came to.
    fn found(&self, widgets: &mut Vec<limen_sdk_rust::ui::Widget>, outcome: &Outcome, lang: &str) {
        let t = |k: &str| catalog().tr(lang, k);
        // The file the answer is about, when it is one: its name, its size and
        // the hash that was asked about in its place.
        if let Some(file) = &self.file {
            widgets.push(label(&file.name).strong());
            widgets.push(label(format!("{} · SHA-256 {}", size_text(file.size), file.sha256)).weak());
        }
        match outcome {
            Outcome::Analysing { polls, .. } => {
                widgets.push(step(
                    t("upload.analysing").replace("{seconds}", &(u64::from(*polls) * POLL_SECONDS).to_string()),
                    "loading",
                ));
                widgets.push(label(t("upload.analysing_hint")).weak());
            }
            Outcome::Uploaded => {
                widgets.push(step(t("upload.sent"), "warning"));
                widgets.push(label(t("upload.sent_hint")).weak());
                widgets.push(row(vec![button(t("upload.check_again"), CAP, "lookup").primary()]));
            }
            Outcome::NotAnIndicator => widgets.push(step(t("result.not_an_indicator"), "warning")),
            Outcome::Failed(indicator, failure) => {
                asked_about(widgets, indicator, lang);
                match failure {
                    // Its own sentence, and not a green one: never seen is not
                    // the same as seen and found clean.
                    Failure::NotKnown => {
                        widgets.push(step(t("result.not_known"), "warning"));
                        widgets.push(label(t("result.not_known_hint")).weak());
                        if self.file.is_some() {
                            widgets.push(label(t("upload.offer")).weak());
                        }
                    }
                    // A refused key is the gate's to say; reached only if the
                    // form is drawn with it anyway.
                    Failure::BadKey => widgets.push(step(t("gate.refused"), "error")),
                    Failure::Quota => widgets.push(step(t("result.quota"), "warning")),
                    Failure::Other(why) => {
                        widgets.push(step(t("result.failed"), "error"));
                        widgets.push(label(why).weak());
                    }
                }
            }
            Outcome::Report(report) => reported(widgets, report, lang),
        }
    }
}

/// What was asked about, as VirusTotal was asked: the kind it was taken for,
/// and the indicator made live again.
fn asked_about(widgets: &mut Vec<limen_sdk_rust::ui::Widget>, indicator: &Indicator, lang: &str) {
    let t = |k: &str| catalog().tr(lang, k);
    widgets.push(label(t(indicator.kind_key())).strong());
    widgets.push(label(indicator.value()).mono());
}

fn reported(widgets: &mut Vec<limen_sdk_rust::ui::Widget>, report: &Report, lang: &str) {
    let t = |k: &str| catalog().tr(lang, k);
    asked_about(widgets, &report.indicator, lang);
    let v = report.votes;
    let counted = |key: &str| {
        t(key)
            .replace("{bad}", &(v.malicious + v.suspicious).to_string())
            .replace("{malicious}", &v.malicious.to_string())
            .replace("{suspicious}", &v.suspicious.to_string())
            .replace("{n}", &v.answered().to_string())
    };
    match report.verdict() {
        Verdict::Malicious => widgets.push(step(counted("verdict.malicious"), "error")),
        Verdict::Suspicious => widgets.push(step(counted("verdict.suspicious"), "warning")),
        Verdict::NotFlagged => {
            widgets.push(step(counted("verdict.not_flagged"), "done"));
            // Said every time: the green tick is about the engines, not the file.
            widgets.push(label(t("verdict.not_flagged_hint")).weak());
        }
        Verdict::NotAnalysed => widgets.push(step(t("verdict.not_analysed"), "warning")),
    }
    widgets.push(
        label(
            t("result.votes")
                .replace("{malicious}", &v.malicious.to_string())
                .replace("{suspicious}", &v.suspicious.to_string())
                .replace("{harmless}", &v.harmless.to_string())
                .replace("{undetected}", &v.undetected.to_string())
                .replace("{other}", &v.other.to_string()),
        )
        .weak(),
    );

    if !report.facts.is_empty() {
        widgets.push(table(
            vec![t("result.fact"), t("result.value")],
            report.facts.iter().map(|(key, value)| vec![t(key), value.clone()]).collect(),
        ));
    }
    if !report.detections.is_empty() {
        widgets.push(label(t("result.detections").replace("{n}", &report.detections.len().to_string())).strong());
        widgets.push(table(
            vec![t("result.engine"), t("result.category"), t("result.name")],
            report
                .detections
                .iter()
                .map(|d| {
                    let category = if d.category == "malicious" { "category.malicious" } else { "category.suspicious" };
                    vec![d.engine.clone(), t(category), d.name.clone()]
                })
                .collect(),
        ));
    }
}
