//! virustotal — what VirusTotal knows about a file hash, a URL, a domain or an
//! IP address.
//!
//! Two ways to ask, and the difference is a key:
//!
//! - **With your own API key**, the answer is read here: how many engines
//!   flagged it, what they called it, and what else is known. The key is kept
//!   in Limen's vault and nowhere else.
//! - **Without one**, its page on VirusTotal is opened in the browser. That
//!   needs no key, and is all that can be done without one: the site does not
//!   answer programs.
//!
//! **A lookup uploads nothing.** A file is asked about by its hash, worked out
//! here; the file itself stays where it is.
//!
//! **Upload and scan sends the file itself**, for VirusTotal's engines to
//! analyse, and waits for their answer. It asks first, and the question says
//! what sending means: what is sent stays with VirusTotal, and its partners and
//! paying customers can download it.
//!
//! What a lookup does send is the indicator being asked about — and a URL can
//! carry somebody's address or a token in it, which is said on the screen
//! rather than left to be found out.
//!
//! "Nothing flagged it" is never said as "it is safe", and "VirusTotal has
//! never seen it" is never said as either: three different findings, three
//! different sentences.
//!
//! ```text
//!   indicator  what is asked about, read out of whatever shape it came in
//!   vt         asking VirusTotal, and reading what it answers
//!   handler    the module: its state, and which method goes where
//!   view       the screen
//! ```
//!
//! Opening the module
//! ------------------
//! Every time it is opened it finds out, in this order, and shows the screen
//! for the first that is not so:
//!
//! 1. **Is the vault open?** Reading the key asks Limen to open it — or, when
//!    there is no vault yet, to create one. Left locked, the screen says so
//!    and offers to unlock; with no vault, it says that and offers to create it.
//! 2. **Is there a key?** If not: a field and a Save button, and nothing else.
//! 3. **Does VirusTotal accept it?** Asked of VirusTotal. Refused: the field
//!    again, saying so. Could not be asked: said as that, with "Check again".
//!
//! Only then the form — what to check, and under it the key: that it is valid,
//! how much of today's allowance is used, and a field to change it.
//!
//! Methods
//! -------
//!   ui          -> opening the module: the checks above, then the screen
//!   check_key   -> the same checks, asked for by "Unlock" or "Check again"
//!   save_key    -> keep the API key typed into the form, and check it
//!   forget_key  -> remove the API key from the vault
//!   source      -> an indicator or a file was chosen: show its field
//!   lookup      -> ask about what the form holds
//!   open        -> its page on VirusTotal, in the browser
//!   upload      -> send the file in the form for its engines to analyse, once confirmed
//!   wait        -> one turn of waiting for that analysis; the screen calls it itself
//!   check_hash  -> the same question from another module, answered as a screen
//!   reputation  -> the same question from another module, answered as data

use std::sync::OnceLock;

mod handler;
mod indicator;
mod view;
mod vt;

#[cfg(test)]
mod tests;

pub(crate) use handler::*;
pub(crate) use indicator::Indicator;
pub(crate) use vt::*;

pub(crate) use limen_sdk_rust::ui::{button, file, label, notice, row, select, separator, step, table, text, window};
pub(crate) use limen_sdk_rust::{json, rpc, Catalog, Handler, Host, RpcError, Value};

use limen_sdk_rust::export_module;

pub(crate) fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| {
        Catalog::new(&[
            ("en", include_str!("../locales/en.toml")),
            ("uk", include_str!("../locales/uk.toml")),
        ])
    })
}

export_module!(VirusTotal);
