//! What is asked about, read out of whatever shape it arrived in.

use crate::indicator::{read, Indicator};

#[test]
fn each_kind_is_taken_for_what_it_is() {
    for (given, expected) in [
        ("44d88612fea8a8f36de82e1278abb02f", Indicator::File("44d88612fea8a8f36de82e1278abb02f".into())),
        ("3395856CE81F2B7382DEE72602F798B642F14140", Indicator::File("3395856ce81f2b7382dee72602f798b642f14140".into())),
        (super::EICAR, Indicator::File(super::EICAR.into())),
        ("https://evil.test/pay?id=7", Indicator::Url("https://evil.test/pay?id=7".into())),
        ("HTTP://Evil.Test", Indicator::Url("HTTP://Evil.Test".into())),
        ("evil.test", Indicator::Domain("evil.test".into())),
        ("Mail.Evil.Test.", Indicator::Domain("mail.evil.test".into())),
        ("203.0.113.7", Indicator::Ip("203.0.113.7".into())),
        ("2001:db8::1", Indicator::Ip("2001:db8::1".into())),
        // An address is asked about by where it is at.
        ("collector@evil.test", Indicator::Domain("evil.test".into())),
    ] {
        assert_eq!(read(given), Some(expected), "{given}");
    }
}

/// What was copied out of a report can be pasted in as it is: defanged, and
/// with the label a list of indicators puts in front.
#[test]
fn a_defanged_or_labelled_indicator_is_read_as_the_live_one() {
    for (given, expected) in [
        ("hxxps://evil[.]test/pay", Indicator::Url("https://evil.test/pay".into())),
        ("hXXp://evil[.]test", Indicator::Url("http://evil.test".into())),
        ("203[.]0[.]113[.]7", Indicator::Ip("203.0.113.7".into())),
        ("evil[.]test", Indicator::Domain("evil.test".into())),
        ("collector[@]evil[.]test", Indicator::Domain("evil.test".into())),
        ("URL: https://evil.test/pay", Indicator::Url("https://evil.test/pay".into())),
        ("IP: 203.0.113.7", Indicator::Ip("203.0.113.7".into())),
        ("Email: collector@evil.test", Indicator::Domain("evil.test".into())),
        ("Redirect: hxxps://second[.]evil[.]test/x", Indicator::Url("https://second.evil.test/x".into())),
        ("  evil.test\n", Indicator::Domain("evil.test".into())),
    ] {
        assert_eq!(read(given), Some(expected), "{given}");
    }
}

/// What is none of the four is said to be none, not sent off to see what
/// VirusTotal makes of it.
#[test]
fn what_is_not_an_indicator_is_not_guessed_at() {
    for given in [
        "",
        "   ",
        "hello",
        "two words",
        "https://",
        // Hex of a length VirusTotal does not look files up by.
        "abcdef",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        // Not a name: no dot, a number for a last label, a bad label.
        "localhost",
        "1.2.3",
        "-bad.test",
        "bad..test",
        "BTC: 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
    ] {
        assert_eq!(read(given), None, "{given:?}");
    }
}

/// Where each is asked about: the API's path, and the page a browser opens.
#[test]
fn each_kind_has_its_place_on_the_api_and_its_page() {
    let file = read(super::EICAR).unwrap();
    assert_eq!(file.api_path(), format!("files/{}", super::EICAR));
    assert_eq!(file.page(), format!("https://www.virustotal.com/gui/file/{}", super::EICAR));

    // A URL's identifier is the URL itself in unpadded URL-safe base64.
    let url = read("https://evil.test/pay?id=7").unwrap();
    assert_eq!(url.api_path(), "urls/aHR0cHM6Ly9ldmlsLnRlc3QvcGF5P2lkPTc");
    assert_eq!(url.page(), "https://www.virustotal.com/gui/search/https%3A%2F%2Fevil.test%2Fpay%3Fid%3D7");

    let domain = read("evil.test").unwrap();
    assert_eq!((domain.api_path().as_str(), domain.page().as_str()), ("domains/evil.test", "https://www.virustotal.com/gui/domain/evil.test"));
    let ip = read("203.0.113.7").unwrap();
    assert_eq!((ip.api_path().as_str(), ip.page().as_str()), ("ip_addresses/203.0.113.7", "https://www.virustotal.com/gui/ip-address/203.0.113.7"));
}

/// A path is handed to curl as text, so nothing in one may be readable as
/// anything but a path — whatever was typed.
#[test]
fn nothing_typed_can_reach_the_request_as_more_than_a_path() {
    for given in ["https://evil.test/\"\nheader = \"x: y", "evil.test\"", "evil.test\nurl = x", "https://evil.test/a b"] {
        if let Some(indicator) = read(given) {
            let path = indicator.api_path();
            assert!(path.chars().all(|c| c.is_ascii_alphanumeric() || "/._-:".contains(c)), "{given:?} -> {path}");
        }
    }
}
