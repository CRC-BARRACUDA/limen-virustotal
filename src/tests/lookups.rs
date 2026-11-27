//! Asking, and what is made of the answer.

use super::*;

fn steps(v: &Value) -> Vec<(String, String)> {
    v["widgets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| w["kind"] == "step")
        .map(|s| (s["state"].as_str().unwrap().to_string(), s["label"].as_str().unwrap().to_string()))
        .collect()
}

fn report_of(indicator: &str, body: &str) -> Report {
    let indicator = indicator::read(indicator).unwrap();
    read_answer(&indicator, 200, body).unwrap()
}

fn fact<'a>(r: &'a Report, key: &str) -> Option<&'a str> {
    r.facts.iter().find(|(k, _)| *k == key).map(|(_, v)| v.as_str())
}

#[test]
fn a_file_s_answer_is_read_for_the_lines_a_person_wants() {
    let r = report_of(EICAR, FILE_ANSWER);
    assert_eq!(r.votes, Votes { malicious: 2, suspicious: 1, harmless: 0, undetected: 60, other: 3 });
    assert_eq!((r.votes.total(), r.votes.answered()), (66, 63));
    assert_eq!(r.verdict(), Verdict::Malicious);
    assert_eq!(fact(&r, "fact.name"), Some("eicar.com"));
    assert_eq!(fact(&r, "fact.size"), Some("68 B"));
    assert_eq!(fact(&r, "fact.threat"), Some("virus.eicar/test"));
    assert_eq!(fact(&r, "fact.first_seen"), Some("2006-05-22 12:42 UTC"));
    assert_eq!(fact(&r, "fact.analysed"), Some("2023-11-14 23:13 UTC"));
    assert_eq!(fact(&r, "fact.tags"), Some("text, eicar"));
    assert_eq!(fact(&r, "fact.reputation"), Some("-42"));
    // Only the engines that flagged it, malicious first, then by name — the
    // same order every time.
    let named: Vec<(&str, &str)> = r.detections.iter().map(|d| (d.engine.as_str(), d.category.as_str())).collect();
    assert_eq!(named, [("BitDefender", "malicious"), ("Kaspersky", "malicious"), ("Zeta", "suspicious")]);
}

#[test]
fn each_kind_s_answer_carries_its_own_facts() {
    let url = report_of("https://evil.test/pay", URL_ANSWER);
    assert_eq!(url.verdict(), Verdict::NotFlagged);
    assert_eq!(fact(&url, "fact.final_url"), Some("https://landing.example.net/login"));
    assert_eq!(fact(&url, "fact.categories"), Some("Malware Sites, phishing"), "each said once");
    assert!(url.detections.is_empty());

    let ip = report_of("203.0.113.7", IP_ANSWER);
    assert_eq!(ip.verdict(), Verdict::Suspicious);
    assert_eq!((fact(&ip, "fact.country"), fact(&ip, "fact.asn")), (Some("NL"), Some("AS64500")));

    // VirusTotal has it and nobody has looked: not "not flagged".
    let domain = report_of("evil.test", DOMAIN_ANSWER);
    assert_eq!(domain.verdict(), Verdict::NotAnalysed);
    assert_eq!(fact(&domain, "fact.created"), Some("2010-01-01 00:00 UTC"));
}

#[test]
fn what_stops_a_report_is_told_apart() {
    let file = indicator::read(EICAR).unwrap();
    assert_eq!(read_answer(&file, 404, NOT_FOUND), Err(Failure::NotKnown));
    assert_eq!(read_answer(&file, 401, "{}"), Err(Failure::BadKey));
    // Forbidden is a good key that may not do this, not a bad key.
    assert!(matches!(read_answer(&file, 403, "{}"), Err(Failure::Other(_))));
    assert_eq!(read_answer(&file, 429, "{}"), Err(Failure::Quota));
    assert_eq!(
        read_answer(&file, 500, r#"{"error":{"message":"Something broke"}}"#),
        Err(Failure::Other("HTTP 500 Something broke".into()))
    );
    assert!(matches!(read_answer(&file, 200, "<html>a proxy's login page</html>"), Err(Failure::Other(_))));
    assert!(matches!(read_answer(&file, 200, "{}"), Err(Failure::Other(_))));
}

/// The request is made for the right thing, with the key from the vault — and
/// the key is on the screen nowhere.
#[test]
fn a_lookup_asks_with_the_vault_s_key_and_shows_the_report() {
    let world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    for lang in ["en", "uk"] {
        let v = m.lookup(&json!({ "indicator": EICAR }), &world, lang);
        assert_eq!(world.asked.borrow().last().unwrap(), &(format!("files/{EICAR}"), KEY.to_string()));
        let (state, label) = &steps(&v)[0];
        assert_eq!(state, "error", "{lang}");
        assert!(label.contains('2') && label.contains("63") && !label.contains('{'), "{lang}: {label}");
        let s = v.to_string();
        assert!(s.contains("eicar.com") && s.contains("Kaspersky") && s.contains("EICAR-Test-File"), "{lang}: {s}");
        assert!(!s.contains(KEY), "{lang}: the API key is on the screen");
        assert!(matches!(m.key_state, KeyState::Accepted(_)));
    }
}

/// "Nothing flagged it" comes with the sentence that it is not "safe"; "never
/// seen" is its own answer, and is not green.
#[test]
fn not_flagged_and_never_seen_are_not_said_as_safe() {
    let world = Fake::answering(200, URL_ANSWER);
    let mut m = opened(&world);
    let v = m.lookup(&json!({ "indicator": "https://evil.test/pay" }), &world, "en");
    assert_eq!(steps(&v)[0].0, "done");
    assert!(v.to_string().contains(&catalog().tr("en", "verdict.not_flagged_hint")));

    let v = m.lookup(&json!({ "indicator": EICAR }), &Fake::answering(404, NOT_FOUND), "en");
    assert_eq!(steps(&v)[0], ("warning".to_string(), catalog().tr("en", "result.not_known")));
    assert!(v.to_string().contains(&catalog().tr("en", "result.not_known_hint")));
    assert!(matches!(m.key_state, KeyState::Accepted(_)), "never seen is an answer to a good key");

    let v = m.lookup(&json!({ "indicator": "evil.test" }), &Fake::answering(200, DOMAIN_ANSWER), "en");
    assert_eq!(steps(&v)[0].0, "warning", "nobody has looked: not a green tick");
}

/// What stops an answer without saying anything about the key leaves the form
/// where it is, with the reason on it.
#[test]
fn a_used_up_allowance_or_no_connection_is_said_on_the_form() {
    let world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    let v = m.lookup(&json!({ "indicator": EICAR }), &Fake::answering(429, "{}"), "en");
    assert_eq!(steps(&v)[0], ("warning".to_string(), catalog().tr("en", "result.quota")));
    assert!(matches!(m.key_state, KeyState::Accepted(_)));

    let mut offline = Fake::answering(200, FILE_ANSWER);
    offline.answer = Err("the request did not get there: could not resolve host".to_string());
    let v = m.lookup(&json!({ "indicator": EICAR }), &offline, "en");
    assert_eq!(steps(&v)[0].0, "error");
    assert!(v.to_string().contains("could not resolve host"));
    assert!(matches!(m.key_state, KeyState::Accepted(_)), "no connection says nothing about the key");
}

/// Its page in the browser needs no question to the API at all.
#[test]
fn opening_the_page_asks_the_api_nothing() {
    let world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    let v = m.open(&json!({ "indicator": "hxxps://evil[.]test/pay" }), &world, "en");
    assert_eq!(world.opened.borrow().as_slice(), ["https://www.virustotal.com/gui/search/https%3A%2F%2Fevil.test%2Fpay"]);
    assert_eq!(v["notice"]["level"], "ok");
    assert!(world.asked.borrow().is_empty());
}

#[test]
fn what_is_not_an_indicator_is_said_and_not_sent() {
    let world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    let v = m.lookup(&json!({ "indicator": "two words" }), &world, "en");
    assert_eq!(m.outcome, Some(Outcome::NotAnIndicator));
    assert_eq!(steps(&v)[0].0, "warning");
    assert!(world.asked.borrow().is_empty());
    assert_eq!(m.lookup(&json!({ "indicator": "" }), &world, "en")["notice"]["level"], "warning");
    m.open(&json!({ "indicator": "two words" }), &world, "en");
    assert!(world.opened.borrow().is_empty());
}

// ---- for other modules ------------------------------------------------------ //

/// The capability's question arrives as `hash`, whatever kind of thing is in
/// it — eml-analyzer sends URLs and addresses under that name too. It is
/// answered without the module's own screen ever having been opened.
#[test]
fn another_module_s_question_is_answered_as_a_screen() {
    let world = Fake::answering(200, URL_ANSWER);
    let mut m = VirusTotal::default();
    let v = m.check(&json!({ "hash": "URL: https://evil.test/pay" }), &world, "en");
    assert_eq!(world.asked.borrow().last().unwrap().0, "urls/aHR0cHM6Ly9ldmlsLnRlc3QvcGF5");
    assert!(v.get("widgets").is_some() && v.get("title").is_some(), "a screen the asker can show: {v}");
    assert_eq!(steps(&v)[0].0, "done");

    // Asked about nothing — a menu that sent a row number and not the row —
    // it says so, rather than answering with an empty screen.
    let v = m.check(&json!({ "id": "3" }), &world, "en");
    assert_eq!(steps(&v)[0], ("warning".to_string(), catalog().tr("en", "result.nothing_given")));

    // With no key, the asker is shown the screen that asks for one.
    let world = Fake::without_key();
    let v = VirusTotal::default().check(&json!({ "hash": EICAR }), &world, "en");
    assert!(v.to_string().contains(&catalog().tr("en", "gate.missing")));
    assert!(world.asked.borrow().is_empty());
}

#[test]
fn another_module_s_question_is_answered_as_data() {
    let ask = |params: Value, world: &Fake| VirusTotal::default().reputation(&params, world);
    let r = ask(json!({ "indicator": EICAR }), &Fake::answering(200, FILE_ANSWER)).unwrap();
    assert_eq!(r["known"], true);
    assert_eq!((r["kind"].as_str(), r["verdict"].as_str()), (Some("file"), Some("malicious")));
    assert_eq!((r["malicious"].as_u64(), r["suspicious"].as_u64(), r["engines"].as_u64()), (Some(2), Some(1), Some(66)));
    assert_eq!(r["facts"]["name"], "eicar.com");
    assert_eq!(r["detections"][0]["engine"], "BitDefender");
    assert_eq!(r["link"], format!("https://www.virustotal.com/gui/file/{EICAR}"));

    // Never seen is an answer — and says so, not "clean".
    let r = ask(json!({ "hash": EICAR }), &Fake::answering(404, NOT_FOUND)).unwrap();
    assert_eq!(r["known"], false);
    assert!(r.get("verdict").is_none());

    // Everything else that stops a report is an error saying which.
    let code = |r: Result<Value, RpcError>| r.unwrap_err().code;
    assert_eq!(code(ask(json!({}), &Fake::answering(200, FILE_ANSWER))), rpc::INVALID_PARAMS);
    assert_eq!(code(ask(json!({ "indicator": "two words" }), &Fake::answering(200, FILE_ANSWER))), rpc::INVALID_PARAMS);
    assert_eq!(code(ask(json!({ "indicator": EICAR }), &Fake::answering(401, "{}"))), rpc::MODULE_ERROR);
    assert_eq!(code(ask(json!({ "indicator": EICAR }), &Fake::answering(429, "{}"))), rpc::MODULE_ERROR);
    let e = ask(json!({ "indicator": EICAR }), &Fake::without_key()).unwrap_err();
    assert_eq!(e.code, rpc::MODULE_ERROR);
    assert!(e.message.contains("no VirusTotal API key"), "{}", e.message);
    // A vault that stayed locked is said as that, not as "no key".
    let mut locked = Fake::answering(200, FILE_ANSWER);
    locked.locked = Some("it was not unlocked");
    let e = ask(json!({ "indicator": EICAR }), &locked).unwrap_err();
    assert!(e.message.contains("locked"), "{}", e.message);
}

#[test]
fn a_date_is_said_as_a_date() {
    assert_eq!(date_text(0), "1970-01-01 00:00 UTC");
    assert_eq!(date_text(1_700_000_000), "2023-11-14 22:13 UTC");
    assert_eq!(date_text(951_782_400), "2000-02-29 00:00 UTC");
}

/// The one test that goes to VirusTotal: the public EICAR test file's hash,
/// with a key that is not one. It proves the request gets there and that a
/// refusal is read as a refusal — and sends nothing of anybody's.
/// `cargo test the_request_reaches -- --ignored --nocapture`
#[test]
#[ignore = "goes to the network"]
fn the_request_reaches_virustotal_and_a_bad_key_is_refused() {
    let file = indicator::read(EICAR).unwrap();
    let (status, body) = fetch(&file, &"0".repeat(64)).expect("curl ran and VirusTotal answered");
    println!("status {status}, {} bytes", body.len());
    assert_eq!(read_answer(&file, status, &body), Err(Failure::BadKey));

    // And the question a key is checked with: a key that is not one is refused
    // there too — which is what the opening screen goes by.
    let (status, body) = fetch_account(&"0".repeat(64)).expect("curl ran and VirusTotal answered");
    println!("account status {status}, {} bytes", body.len());
    assert_eq!(status, 401, "a bad key was answered with {status}: {body}");
}
