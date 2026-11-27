# limen-virustotal

What VirusTotal knows about a file hash, a URL, a domain or an IP address.

It works with your own VirusTotal API key, and asks for one before anything
else. With it, three things:

* **Look up**: the answer is read here — how many engines flagged it, what they
  called it, and what else is known about it.
* **Upload and scan**: the file itself is sent, VirusTotal's engines analyse
  it, and the result appears here when they are done.
* **Open on VirusTotal**: its page is opened in the browser.

## What it takes

| Kind | Example |
|---|---|
| A file, by its hash | an MD5, SHA-1 or SHA-256, or a file chosen from disk |
| A URL | `https://example.org/path?x=1` |
| A domain | `example.org` |
| An IP address | `203.0.113.7`, `2001:db8::1` |

An indicator is read in whatever shape it arrives:

* **defanged** — `hxxps://evil[.]test`, `203[.]0[.]113[.]7`, `a[@]evil[.]test` —
  so what was copied out of a report can be pasted in as it is;
* **labelled** by the list it came out of — `URL: https://…`, `IP: …`;
* an **e-mail address** is asked about by its domain.

What is none of the four is said to be none, and is not sent anywhere.

## A file: looked up, or sent

Set **What to check** to File, choose the file, and there are two different
things to do with it.

**Look up** works out the file's SHA-256 here and asks about the hash. The file
goes nowhere. If VirusTotal has seen that exact file before, its report is
shown; if not, the screen says it has never seen it.

**Upload and scan** sends the file itself. VirusTotal runs it through its
engines — which is the only way to get a verdict on a file nobody has submitted
before — and the screen waits, asking every 20 seconds, until the result is
ready. That usually takes a minute or two; if it takes much longer the screen
stops asking and leaves a **Check again** button.

Sending is not the same kind of act as asking, and the button asks first:

> The file chosen will be uploaded to VirusTotal and kept there. Its partners
> and paying customers can download what is uploaded. Do not send anything
> confidential or anything with personal data in it.

Files up to 32 MB go straight in; larger ones, up to 650 MB, through an address
VirusTotal makes for the one upload.

## What it says

Three different findings, in three different sentences:

* **Flagged** — by how many engines, as malicious or as suspicious, and what
  each called it.
* **Not flagged** — by any engine that looked. Said every time with the
  sentence that this is what the engines said and not a finding that it is
  safe: something new, or made for one target, is flagged by nobody at first.
* **Never seen** — VirusTotal has no record of it. Not the same as clean, and
  never shown with a green tick.

With the verdict come the facts for the kind: for a file its name, type, size,
threat label, hashes and when it was first and last submitted; for a URL where
it actually leads; for a domain its registrar and registration date; for an
address its country, network and owner.

## Opening the module

Every time the module is opened it checks three things, in order, and shows the
screen for the first that is not so.

1. **Is Limen's vault open?** The API key lives there. If the vault is locked,
   Limen asks you to unlock it. Left locked, the screen says so and has one
   button: **Unlock**. If Limen has **no vault yet**, it offers to create one —
   you choose the master password; turned down, the screen says there is no
   vault and has one button: **Create the vault**.
2. **Is there an API key?** If not, the screen has one field and one button:
   the key, and **Save**. A free VirusTotal account has a key.
3. **Does VirusTotal accept the key?** VirusTotal is asked. If it refuses the
   key, the field is shown again, saying so. If VirusTotal could not be asked —
   no connection — that is said as what it is, with **Check again**; it is not
   called a bad key.

Only a key VirusTotal accepts leads to the form. Under the form is the key
itself: that it is valid, how many of today's questions are used, a field for a
new key and the **Change API token** button — and **Forget the key**.

A key that stops working while the form is open (revoked, say) is found out by
the next question, and the screen goes back to step 3.

## The API key

* It is kept in **Limen's vault**, in this module's own compartment, and
  nowhere else — not in a file beside the module, and not in its memory between
  questions. On Limen's Vault page it is under `virustotal`, as `api_key`.
* The field is masked, and once a key is kept the form shows a fresh, empty
  one; the key is never shown back.
* Checking the key asks VirusTotal about the key's own account, which also says
  how much of the day's allowance is used. Opening the module again within a
  minute does not ask twice.
* A free key allows 4 questions a minute and 500 a day, for non-commercial use.
  When the allowance is used up the screen says so.

## What leaves the machine

* **The indicator you ask about**, to VirusTotal. A hash says nothing about a
  file but whether VirusTotal has seen one like it. A **URL** is different: it
  can carry somebody's address or a token in it, and asking about it tells
  VirusTotal that URL. The screen says so.
* **A file, only when you press Upload and scan and confirm.** A lookup never
  sends one. What is uploaded is kept by VirusTotal and can be downloaded by its
  partners and paying customers.
* **Your API key**, to VirusTotal, in a request header. It is handed to curl on
  its standard input rather than its command line, where every other program on
  the machine could read it.

## For other modules

Provides `osint.reputation`.

```
check_hash {"hash"}       -> the answer as a screen, for the asker to show
reputation {"indicator"}  -> the answer as data
```

`check_hash` is the name the capability has always had, and an indicator of any
kind is taken under `hash` — eml-analyzer's **Check OSINT** sends URLs and
addresses under it too. `check` is the same method by a truer name, and
`indicator`, `url`, `domain` and `ip` are accepted as names for the parameter.

`reputation` answers

```
{"known": true, "kind", "indicator", "verdict", "malicious", "suspicious",
 "harmless", "undetected", "engines", "facts", "detections", "link"}
```

where `verdict` is `malicious`, `suspicious`, `not_flagged` or `not_analysed`.
For what VirusTotal has never seen it answers `{"known": false, …}` — an answer,
and not the same as a clean one. Everything else that stops a report — no key, a
refused key, a used-up allowance, no connection — is an **error** saying which.

Other modules can ask, and cannot upload: sending a file is only ever done from
this module's own screen, by a person who was asked first.

## Permissions

* `network` — `www.virustotal.com`, and nothing else.
* `secrets` — the API key, in Limen's vault.
* `subprocess` — the request is made with the system's `curl`, as Limen's own
  are.
* `filesystem` — the file you choose: read to work out its hash, and sent only
  by Upload and scan.

## Building

```
scripts/package.sh
```

builds the library for this platform into `dist/`, with its checksum, and
refreshes the copy a locally-run Limen loads.

## Languages

English and Ukrainian.

## Licence

GPL-3.0-or-later.
