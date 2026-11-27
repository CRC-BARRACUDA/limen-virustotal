//! Opening the module: the vault, the key, and whether the key is good —
//! and which screen each of those leads to.

use super::*;

fn ids(v: &Value) -> Vec<String> {
    v["widgets"].as_array().unwrap().iter().filter_map(|w| w.get("id").and_then(Value::as_str).map(str::to_string)).collect()
}

fn buttons(v: &Value) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(o) => {
                if o.get("kind") == Some(&json!("button")) {
                    out.push(o["action"]["method"].as_str().unwrap_or("").to_string());
                }
                o.values().for_each(|x| walk(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(v, &mut out);
    out
}

/// A locked vault: opening the module asks for it to be opened — that is what
/// reading the key does — and when it stays locked the screen says so and
/// offers to try again. Nothing else is on it.
#[test]
fn a_locked_vault_is_asked_to_open_and_said_when_it_stays_locked() {
    let mut world = Fake::answering(200, FILE_ANSWER);
    world.locked = Some("Limen's vault stayed locked: it was not unlocked");
    let mut m = opened(&world);
    assert_eq!(m.key_state, KeyState::Locked("Limen's vault stayed locked: it was not unlocked".into()));
    for lang in ["en", "uk"] {
        let v = m.view(lang);
        assert_eq!(buttons(&v), ["check_key"], "{lang}: only a way to unlock");
        assert!(ids(&v).is_empty(), "{lang}: no fields: {v}");
        assert!(v.to_string().contains(&catalog().tr(lang, "gate.locked")), "{lang}");
    }
    assert_eq!(*world.accounts_asked.borrow(), 0, "VirusTotal is not asked about a key nobody has");

    // Unlocked and tried again: on to the next thing.
    world.locked = None;
    m.check_key(&world);
    assert!(matches!(m.key_state, KeyState::Accepted(_)));
}

/// No vault at all: Limen offers to create one when the key is asked for, and
/// when that is turned down the screen says there is none — not that one is
/// "locked" — and offers to create it.
#[test]
fn with_no_vault_the_screen_says_so_and_offers_to_create_one() {
    let mut world = Fake::without_key();
    world.no_vault = Some("Limen has no vault: none was created");
    let mut m = opened(&world);
    assert_eq!(m.key_state, KeyState::NoVault("Limen has no vault: none was created".into()));
    for lang in ["en", "uk"] {
        let v = m.view(lang);
        assert_eq!(buttons(&v), ["check_key"], "{lang}");
        assert!(ids(&v).is_empty(), "{lang}: no key field before there is somewhere to keep a key");
        let s = v.to_string();
        assert!(s.contains(&catalog().tr(lang, "gate.no_vault")) && s.contains(&catalog().tr(lang, "gate.create_vault")), "{lang}: {s}");
        assert!(!s.contains(&catalog().tr(lang, "gate.locked")), "{lang}: a vault that is not there is not locked");
    }
    assert_eq!(*world.accounts_asked.borrow(), 0);

    // Created, and tried again: on to asking for the key.
    world.no_vault = None;
    m.check_key(&world);
    assert_eq!(m.key_state, KeyState::Missing);

    // Another module asking is told the same thing, in words.
    let mut world = Fake::without_key();
    world.no_vault = Some("none was created");
    let e = VirusTotal::default().reputation(&json!({ "indicator": EICAR }), &world).unwrap_err();
    assert!(e.message.contains("no vault"), "{}", e.message);
}

/// An open vault with no key in it: a field and a Save button, and nothing
/// else.
#[test]
fn with_no_key_there_is_only_a_field_and_a_save_button() {
    let world = Fake::without_key();
    let m = opened(&world);
    assert_eq!(m.key_state, KeyState::Missing);
    for lang in ["en", "uk"] {
        let v = m.view(lang);
        assert_eq!(ids(&v), ["key0"], "{lang}");
        assert_eq!(buttons(&v), ["save_key"], "{lang}");
        let field = &v["widgets"].as_array().unwrap().iter().find(|w| w["id"] == "key0").unwrap();
        assert_eq!(field["password"], true);
        let save = v.to_string();
        assert!(save.contains(&format!("\"text\":\"{}\"", catalog().tr(lang, "key.save"))), "{lang}: {save}");
    }
    assert_eq!(*world.accounts_asked.borrow(), 0);
}

/// The key is checked every time the module is opened, and only a key
/// VirusTotal accepts leads to the form.
#[test]
fn a_key_virustotal_accepts_leads_to_the_form() {
    let world = Fake::answering(200, FILE_ANSWER);
    let m = opened(&world);
    assert_eq!(m.key_state, KeyState::Accepted(Some((12, 500))));
    assert_eq!(*world.accounts_asked.borrow(), 1);
    for lang in ["en", "uk"] {
        let v = m.view(lang);
        // The form, and under it the key: a field to change it, and the button.
        assert_eq!(ids(&v), ["source", "indicator", "key0"], "{lang}");
        assert_eq!(buttons(&v), ["lookup", "open", "save_key", "forget_key"], "{lang}");
        let s = v.to_string();
        assert!(s.contains(&format!("\"text\":\"{}\"", catalog().tr(lang, "key.change"))), "{lang}: {s}");
        // That it is good, and how much of today is left.
        assert!(s.contains("12") && s.contains("500") && !s.contains("{used}"), "{lang}: {s}");
        assert!(!s.contains(KEY), "{lang}: the key is on the screen");
    }
    assert_eq!(catalog().tr("en", "key.change"), "Change API token");
}

/// A key VirusTotal refuses does not lead to the form: the screen says it is
/// refused and asks for the right one.
#[test]
fn a_key_virustotal_refuses_is_said_and_asked_for_again() {
    let mut world = Fake::answering(200, FILE_ANSWER);
    world.account_answer = Ok((401, r#"{"error":{"code":"WrongCredentialsError"}}"#.to_string()));
    let m = opened(&world);
    assert_eq!(m.key_state, KeyState::Refused);
    let v = m.view("en");
    assert_eq!(ids(&v), ["key0"]);
    assert_eq!(buttons(&v), ["save_key"]);
    assert!(v.to_string().contains(&catalog().tr("en", "gate.refused")));
}

/// VirusTotal not answering is not the key being bad: it is said as what it
/// is, with a way to try again and a way to change the key.
#[test]
fn a_key_that_could_not_be_checked_is_not_called_bad() {
    let mut world = Fake::answering(200, FILE_ANSWER);
    world.account_answer = Err("the request did not get there: could not resolve host".to_string());
    let mut m = opened(&world);
    assert!(matches!(m.key_state, KeyState::Unverified(_)));
    let v = m.view("en");
    assert_eq!(buttons(&v), ["check_key", "save_key"]);
    assert!(v.to_string().contains("could not resolve host"));
    world.account_answer = Ok((500, "{}".to_string()));
    world.answer = Ok((500, "{}".to_string()));
    m.check_key(&world);
    assert_eq!(m.key_state, KeyState::Unverified("HTTP 500".into()));
}

/// An answer about the account that settles nothing — it may not be read,
/// say — is not taken for a bad key: the key is tried on a lookup instead.
#[test]
fn a_key_is_tried_on_a_lookup_when_the_account_question_settles_nothing() {
    let mut world = Fake::answering(200, FILE_ANSWER);
    world.account_answer = Ok((403, r#"{"error":{"code":"ForbiddenError"}}"#.to_string()));
    let m = opened(&world);
    assert_eq!(m.key_state, KeyState::Accepted(None));
    assert_eq!(world.asked.borrow().len(), 1, "one lookup, of the file everybody has");
    assert!(world.asked.borrow()[0].0.starts_with("files/275a021b"));

    // And refused there is refused.
    let mut world = Fake::answering(401, "{}");
    world.account_answer = Ok((403, "{}".to_string()));
    assert_eq!(opened(&world).key_state, KeyState::Refused);
    // A used-up allowance is the answer to a good key.
    let mut world = Fake::answering(429, "{}");
    world.account_answer = Ok((404, "{}".to_string()));
    assert_eq!(opened(&world).key_state, KeyState::Accepted(None));
}

/// Opened again straight away, VirusTotal is not asked the same thing twice;
/// asked for by the button, it is.
#[test]
fn an_accepted_key_is_not_checked_again_at_once() {
    let world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    m.enter(&world);
    m.enter(&world);
    assert_eq!(*world.accounts_asked.borrow(), 1);
    m.check_key(&world);
    assert_eq!(*world.accounts_asked.borrow(), 2);

    // A key that was not accepted is asked about every time.
    let mut bad = Fake::answering(200, FILE_ANSWER);
    bad.account_answer = Ok((401, "{}".to_string()));
    let mut m = opened(&bad);
    m.enter(&bad);
    assert_eq!(*bad.accounts_asked.borrow(), 2);
}

/// Saving a key keeps it in the vault and finds out at once whether it is
/// good — which is what decides the next screen.
#[test]
fn saving_a_key_keeps_it_and_checks_it() {
    let fresh = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";
    let world = Fake::without_key();
    let mut m = opened(&world);
    // The form sends the field under the id it was drawn with.
    let v = m.save_key(&json!({ "key0": format!("  {fresh} ") }), &world, "en");
    assert_eq!(world.key.borrow().as_deref(), Some(fresh));
    assert!(matches!(m.key_state, KeyState::Accepted(_)));
    assert_eq!(v["notice"]["level"], "ok");
    assert_eq!(ids(&v), ["source", "indicator", "key1"], "on to the form, with a new key field");
    assert!(!v.to_string().contains(fresh), "the key came back on the screen");
    assert!(world.asked.borrow().is_empty(), "saving a key looks nothing up");

    // The old field's value, still in Limen's memory and sent again, is not
    // taken for a new key.
    let v = m.save_key(&json!({ "key0": "another-key-that-was-typed-before-0123456789" }), &world, "en");
    assert_eq!(v["notice"]["level"], "warning");
    assert_eq!(world.key.borrow().as_deref(), Some(fresh));

    // A key VirusTotal refuses is kept — it is what was typed — and said to be
    // refused, on the screen that asks for another.
    let mut refusing = Fake::without_key();
    refusing.account_answer = Ok((401, "{}".to_string()));
    let mut m = opened(&refusing);
    let v = m.save_key(&json!({ "key0": fresh }), &refusing, "en");
    assert_eq!((v["notice"]["level"].as_str(), &m.key_state), (Some("error"), &KeyState::Refused));
    assert_eq!(ids(&v), ["key1"]);

    // What is not a key is not kept, and keeps its field.
    for bad in ["short", "has spaces in it which a key never has, anywhere", "quote\"and-newline\nheader = x: yyyyyyyyyyyyyyy"] {
        let world = Fake::without_key();
        let mut m = opened(&world);
        let v = m.save_key(&json!({ "key0": bad }), &world, "en");
        assert_eq!(v["notice"]["level"], "error", "{bad:?}");
        assert!(world.key.borrow().is_none(), "{bad:?}");
        assert_eq!(m.key_field(), "key0");
    }
    assert_eq!(opened(&world).save_key(&json!({}), &world, "en")["notice"]["level"], "warning");
    assert!(key_shaped(KEY) && !key_shaped("") && !key_shaped(&"a".repeat(200)));
}

/// The vault would not take the key: said, and not reported as kept.
#[test]
fn a_key_the_vault_would_not_take_is_not_said_to_be_kept() {
    let mut world = Fake::without_key();
    let mut m = opened(&world);
    world.locked = Some("the vault was not unlocked");
    let v = m.save_key(&json!({ "key0": KEY }), &world, "en");
    assert_eq!(v["notice"]["level"], "error");
    assert!(v["notice"]["text"].as_str().unwrap().contains("the vault was not unlocked"));
    assert_eq!(m.key_state, KeyState::Missing);
}

#[test]
fn forgetting_the_key_goes_back_to_asking_for_one() {
    let world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    // The button says what it is about to do.
    assert!(m.view("en").to_string().contains("\"confirm\""));
    let v = m.forget_key(&world, "en");
    assert!(world.key.borrow().is_none());
    assert_eq!((v["notice"]["level"].as_str(), &m.key_state), (Some("ok"), &KeyState::Missing));
    assert_eq!(ids(&v), ["key0"]);
}

/// A key that stops being accepted while the form is open — revoked, say — is
/// found out by the next question, and the screen goes back to asking for one.
#[test]
fn a_key_refused_mid_way_takes_the_screen_back_to_the_gate() {
    let world = Fake::answering(401, r#"{"error":{"code":"WrongCredentialsError"}}"#);
    let mut m = opened(&world);
    assert!(matches!(m.key_state, KeyState::Accepted(_)));
    let v = m.lookup(&json!({ "indicator": EICAR }), &world, "en");
    assert_eq!(m.key_state, KeyState::Refused);
    assert_eq!(ids(&v), ["key0"]);

    // A vault locked again in the meantime, likewise.
    let mut world = Fake::answering(200, FILE_ANSWER);
    let mut m = opened(&world);
    world.locked = Some("it was not unlocked");
    let v = m.lookup(&json!({ "indicator": EICAR }), &world, "en");
    assert!(matches!(m.key_state, KeyState::Locked(_)));
    assert_eq!(buttons(&v), ["check_key"]);
    assert!(world.asked.borrow().is_empty());
}

#[test]
fn the_allowance_is_read_when_virustotal_says_it() {
    assert_eq!(daily_allowance(ACCOUNT), Some((12, 500)));
    assert_eq!(daily_allowance(r#"{"data":{"attributes":{}}}"#), None);
    assert_eq!(daily_allowance("not json"), None);
    // Accepted without saying: still accepted, and nothing is made up.
    let mut world = Fake::answering(200, FILE_ANSWER);
    world.account_answer = Ok((200, "{}".to_string()));
    let m = opened(&world);
    assert_eq!(m.key_state, KeyState::Accepted(None));
    assert!(m.view("en").to_string().contains(&catalog().tr("en", "key.accepted")));
}
