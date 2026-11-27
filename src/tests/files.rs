//! A file: asked about by its hash, and sent only when that is asked for.

use super::*;

/// A file of its own for one test, removed when the test is done with it.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn with(test: &str, bytes: &[u8]) -> Scratch {
        let path = std::env::temp_dir().join(format!("limen-vt-{}-{test}.bin", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        Scratch(path)
    }
    fn path(&self) -> String {
        self.0.to_string_lossy().into_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn has_upload_button(v: &Value) -> bool {
    v.to_string().contains("\"method\":\"upload\"")
}

#[test]
fn a_file_is_read_for_its_hash() {
    let file = Scratch::with("hash", b"abc");
    let read = local_file(&file.path()).unwrap();
    assert_eq!((read.size, read.sha256.as_str()), (3, ABC_SHA256));
    assert!(read.name.starts_with("limen-vt-") && read.name.ends_with("-hash.bin"), "{}", read.name);
    assert!(local_file("/no/such/limen-vt-file").unwrap_err().contains("/no/such/limen-vt-file"));
    assert!(local_file(&std::env::temp_dir().to_string_lossy()).is_err(), "a folder is not a file");
}

/// Looking a file up asks about its hash — and sends the file nowhere.
#[test]
fn looking_a_file_up_asks_about_its_hash_and_sends_nothing() {
    let file = Scratch::with("lookup", b"abc");
    let world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    let v = m.lookup(&json!({ "source": "file", "file": file.path() }), &world, "en");
    assert_eq!(world.asked.borrow().last().unwrap().0, format!("files/{ABC_SHA256}"));
    assert!(world.uploaded.borrow().is_empty(), "a lookup uploaded the file");
    let s = v.to_string();
    assert!(s.contains(ABC_SHA256) && s.contains("-lookup.bin"), "{s}");

    // The source chosen is what is asked about: the file's hash, whatever is
    // still in the other field — and the other field once the form says so.
    m.lookup(&json!({ "source": "file", "indicator": "evil.test", "file": file.path() }), &world, "en");
    assert_eq!(world.asked.borrow().last().unwrap().0, format!("files/{ABC_SHA256}"));
    m.lookup(&json!({ "source": "indicator", "indicator": "evil.test", "file": file.path() }), &world, "en");
    assert_eq!(world.asked.borrow().last().unwrap().0, "domains/evil.test");
    assert!(m.file.is_none());
}

/// One dropdown, and the one field — and the buttons — that go with it.
#[test]
fn the_form_shows_the_field_and_buttons_of_what_was_chosen() {
    let ids = |v: &Value| -> Vec<String> {
        v["widgets"].as_array().unwrap().iter().filter_map(|w| w.get("id").and_then(Value::as_str).map(str::to_string)).collect()
    };
    let world = Fake::answering(200, FILE_ANSWER);
    for lang in ["en", "uk"] {
        let t = |k: &str| catalog().tr(lang, k);
        let mut m = opened(&world);
        let v = m.view(lang);
        assert_eq!(ids(&v), ["source", "indicator", "key0"], "{lang}: it opens on an indicator");
        assert!(!has_upload_button(&v), "{lang}: there is no file to send yet");
        assert_eq!(v["widgets"][2]["on_change"]["method"], "source");
        assert_eq!(v["widgets"][2]["options"], json!([t("source.indicator"), t("source.file")]));

        // The dropdown answers with the label it showed.
        let v = m.choose_source(&json!({ "source": t("source.file") }), lang);
        assert_eq!(m.source, Source::File, "{lang}");
        assert_eq!(ids(&v), ["source", "file", "key0"], "{lang}");
        assert!(has_upload_button(&v), "{lang}");

        let v = m.choose_source(&json!({ "source": t("source.indicator") }), lang);
        assert_eq!(ids(&v), ["source", "indicator", "key0"], "{lang}");
    }
    // Changing it keeps what was typed and drops what was found.
    let mut m = opened(&world);
    m.lookup(&json!({ "indicator": EICAR }), &world, "en");
    assert!(m.outcome.is_some());
    m.choose_source(&json!({ "source": "file" }), "en");
    assert!(m.outcome.is_none());
    assert_eq!(m.asked, EICAR);
}

fn upload_button(v: &Value) -> Value {
    v["widgets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| w["kind"] == "row")
        .flat_map(|w| w["children"].as_array().cloned().unwrap_or_default())
        .find(|c| c["action"]["method"] == "upload")
        .expect("the upload button")
}

/// Sending the file is always offered, and always behind a question that says
/// what sending means — in the language of the screen.
#[test]
fn uploading_is_always_there_and_always_asks_first() {
    for lang in ["en", "uk"] {
        let mut m = opened(&Fake::answering(200, FILE_ANSWER));
        let v = m.choose_source(&json!({ "source": "file" }), lang);
        assert!(has_upload_button(&v), "{lang}");
        let confirm = &upload_button(&v)["confirm"];
        assert_eq!(confirm["title"], catalog().tr(lang, "upload.confirm_title"), "{lang}");
        assert_eq!(confirm["subject"], catalog().tr(lang, "upload.confirm_subject"), "{lang}");
        assert_eq!(confirm["confirm_label"], catalog().tr(lang, "upload.confirm_yes"), "{lang}");
    }
    // The question says the two things that matter.
    let subject = catalog().tr("en", "upload.confirm_subject");
    assert!(subject.contains("kept there") && subject.contains("confidential"), "{subject}");
}

/// Upload and scan sends the file itself, with the vault's key, and then waits
/// for the engines by itself.
#[test]
fn an_upload_sends_the_file_itself_and_starts_waiting() {
    let file = Scratch::with("send", b"abc");
    let world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    let v = m.upload(&json!({ "file": file.path() }), &world, "en");
    assert_eq!(world.uploaded.borrow().as_slice(), [file.path()]);
    assert_eq!(m.outcome, Some(Outcome::Analysing { id: "YWJjOjE3MDA=".into(), polls: 0 }));
    assert!(world.asked.borrow().is_empty(), "nothing is looked up before the engines have answered");
    // The screen asks again without being pressed.
    assert_eq!(v["auto"], json!({ "capability": "osint.reputation", "method": "wait", "args": {} }));
    let s = v.to_string();
    assert!(s.contains(ABC_SHA256) && s.contains("-send.bin") && !s.contains(KEY) && !s.contains("{seconds}"), "{s}");
}

/// Each "not yet" carries the next question; the first "done" ends the wait
/// with the file's report.
#[test]
fn the_wait_goes_on_until_the_engines_are_done_and_ends_with_the_report() {
    let file = Scratch::with("wait", b"abc");
    let world = Fake::answering(200, FILE_ANSWER);
    *world.analysis_answers.borrow_mut() = vec![(200, QUEUED.to_string()), (200, QUEUED.to_string()), (200, COMPLETED.to_string())];
    let mut m = opened(&world);
    m.upload(&json!({ "file": file.path() }), &world, "en");

    for turn in 1..=2u32 {
        let v = m.wait(&world, "en");
        assert_eq!(m.outcome, Some(Outcome::Analysing { id: "YWJjOjE3MDA=".into(), polls: turn }), "turn {turn}");
        assert_eq!(v["auto"]["method"], "wait", "turn {turn}: the wait goes on");
        assert!(world.asked.borrow().is_empty());
    }
    let v = m.wait(&world, "en");
    assert!(matches!(m.outcome, Some(Outcome::Report(_))), "{:?}", m.outcome);
    assert!(v.get("auto").is_none(), "the wait is over: nothing more is asked");
    assert_eq!(world.asked.borrow().last().unwrap().0, format!("files/{ABC_SHA256}"));
    assert!(v.to_string().contains("Kaspersky"));
    // It asked about the analysis it was given, and waited between questions.
    assert_eq!(world.analyses_asked.borrow().as_slice(), ["YWJjOjE3MDA=", "YWJjOjE3MDA=", "YWJjOjE3MDA="]);
    assert_eq!(world.paused.borrow().as_slice(), [POLL_SECONDS, POLL_SECONDS, POLL_SECONDS]);
    // A free key allows four questions a minute; this asks fewer.
    const { assert!(60 / POLL_SECONDS < 4) };
}

/// An analysis that never finishes is not waited for forever: the screen stops
/// asking, says so, and leaves a button to ask by hand.
#[test]
fn the_wait_gives_up_and_says_how_to_go_on() {
    let file = Scratch::with("slow", b"abc");
    let world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    m.upload(&json!({ "file": file.path() }), &world, "en");
    let mut last = Value::Null;
    for _ in 0..POLLS {
        last = m.wait(&world, "en");
    }
    assert_eq!(m.outcome, Some(Outcome::Uploaded));
    assert!(last.get("auto").is_none());
    assert!(last.to_string().contains("\"method\":\"lookup\""), "a way to check again by hand");
    // Waiting when nothing is being waited for changes nothing.
    let before = world.paused.borrow().len();
    m.wait(&world, "en");
    assert_eq!(world.paused.borrow().len(), before);
}

#[test]
fn an_upload_that_is_refused_says_why_and_nothing_is_claimed() {
    let file = Scratch::with("refused", b"abc");
    for (answer, expected) in [
        (Ok((429, "{}".to_string())), Failure::Quota),
        (Ok((413, r#"{"error":{"message":"File too large"}}"#.to_string())), Failure::Other("HTTP 413 File too large".into())),
        (Err("the request did not get there: timed out".to_string()), Failure::Other("the request did not get there: timed out".into())),
    ] {
        let mut world = Fake::answering(200, FILE_ANSWER);
        world.upload_answer = answer;
        let mut m = opened(&world);
        let v = m.upload(&json!({ "file": file.path() }), &world, "en");
        assert!(matches!(&m.outcome, Some(Outcome::Failed(_, f)) if *f == expected), "{:?}", m.outcome);
        assert!(v.get("auto").is_none());
        assert!(matches!(m.key_state, KeyState::Accepted(_)));
    }

    // A key refused at the upload: back to the screen that asks for one.
    let mut world = Fake::answering(200, FILE_ANSWER);
    world.upload_answer = Ok((401, "{}".to_string()));
    let mut m = opened(&world);
    m.upload(&json!({ "file": file.path() }), &world, "en");
    assert_eq!(m.key_state, KeyState::Refused);

    // No file chosen, or one that is not there: said, and nothing is sent.
    let world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    assert_eq!(m.upload(&json!({ "file": "" }), &world, "en")["notice"]["level"], "warning");
    assert_eq!(m.upload(&json!({ "file": "/no/such/limen-vt-file" }), &world, "en")["notice"]["level"], "error");
    assert!(world.uploaded.borrow().is_empty());
}

/// What VirusTotal names the analysis goes into the next request's address,
/// so it is taken only if it is made of what an identifier is made of.
#[test]
fn an_analysis_id_is_taken_only_if_it_is_one() {
    assert_eq!(analysis_id(r#"{"data":{"type":"analysis","id":"YWJj_-OjE3MDA="}}"#).as_deref(), Some("YWJj_-OjE3MDA="));
    for bad in [r#"{"data":{"id":""}}"#, r#"{"data":{"id":"a/b"}}"#, r#"{"data":{"id":"a\"\nurl = x"}}"#, r#"{"data":{}}"#, "not json"] {
        assert_eq!(analysis_id(bad), None, "{bad}");
    }
    assert!(analysis_done(200, COMPLETED) && !analysis_done(200, QUEUED) && !analysis_done(404, COMPLETED) && !analysis_done(200, "{}"));
}

/// A file's name goes to curl as text, so a comma or a quote in one must stay
/// part of the name.
#[test]
fn a_file_s_path_reaches_curl_as_a_name_and_nothing_more() {
    assert_eq!(form_file("/tmp/a.bin").as_deref(), Some("file=@\"/tmp/a.bin\""));
    assert_eq!(form_file("/tmp/a,b;type=x.bin").as_deref(), Some("file=@\"/tmp/a,b;type=x.bin\""));
    assert_eq!(form_file("/tmp/say \"hi\".bin").as_deref(), Some("file=@\"/tmp/say \\\"hi\\\".bin\""));
    assert_eq!(form_file(r"C:\Users\a\x.bin").as_deref(), Some("file=@\"C:\\\\Users\\\\a\\\\x.bin\""));
    assert_eq!(form_file("/tmp/two\nlines"), None);
}
