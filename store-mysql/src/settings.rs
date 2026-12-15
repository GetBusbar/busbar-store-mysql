// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SETTINGS BAG, and its bag rule (MIGRATE-ON-BOOT §A5 settings; IF §7.2 round 31): `open` and `check` accept
//! the current bag and a 1.5.5 one. The current bag is `{"url": "mysql://...", "input_budget": N}`. 1.5.5 read
//! only `url`: every other key it carried is dropped with one report line naming it (never its value), and the
//! `input_budget` 1.6 requires is added (64 MiB); a 1.5.5 bag's `input_budget` under `max_out` is dropped first, with its
//! line, so an upgraded config always opens (u1). A bag that was canonical settles to nothing, so a second `open`
//! of the returned CONFIG is a fixed point.

use std::collections::BTreeSet;

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::secure::SecureVec;

/// The JSON Schema of the bag. It covers every shape `open` accepts (round 31): the current one and a 1.5.5 bag,
/// whose other keys the store drops and states back through CONFIG, so it names no `additionalProperties`.
pub(crate) const SETTINGS_SCHEMA: &str = include_str!("settings.schema.json");

/// The input budget a 1.5.5 bag gains (64 MiB).
pub(crate) const INPUT_BUDGET: u64 = 67_108_864;

const URL_KEY: &str = "url";
const BUDGET_KEY: &str = "input_budget";

/// What `open` learned from the bag.
pub(crate) struct Settled {
    /// The connection URL's UTF-8 bytes (it carries the login): wiped when dropped.
    pub(crate) url: SecureVec,
    /// The most request bytes one entry accepts.
    pub(crate) budget: usize,
    /// The canonical bag, when the bag held anything the store drops or lacked what it adds; `None` = canonical.
    pub(crate) canonical: Option<SecureVec>,
    /// One report line per dropped or added key.
    pub(crate) report: Vec<String>,
}

fn config(text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// Containers a bag may nest: the recursion limit of the serde_json reading the bag had (128
/// counted down, refused at zero, so 127 levels).
const DEPTH: usize = 128;

/// The bag is not one JSON document.
struct Malformed;

/// The bag's top-level value, as `settle` needs it.
enum Top {
    /// Not an object: its kind, for the refusal.
    Other(&'static str),
    /// An object's members.
    Object(Members),
}

/// What an object bag holds. A member named twice keeps its last value, as a JSON map did.
#[derive(Default)]
struct Members {
    /// `url`: `None` absent; `Some(None)` not a string; else the string, decoded into a wiping buffer.
    url: Option<Option<SecureVec>>,
    /// `input_budget`: `None` absent; `Some(None)` not a whole non-negative number ([`whole_number`]).
    budget: Option<Option<u64>>,
    /// Every other member's name (sorted, once each).
    others: BTreeSet<String>,
}

/// The bag's own JSON reader (busbar#463). A general reader (serde_json) decodes an escaped string
/// through a plain scratch buffer it drops unwiped, and that string is the URL with its password.
/// This one checks the whole document in place and decodes only `url`, straight into a
/// [`SecureVec`] sized from the raw text (an escape never lengthens it), so no plain copy is made.
/// It accepts what the serde_json reading accepted: one UTF-8 JSON document, any number form,
/// paired `\u` surrogates, at most 127 nested containers, whitespace around it and nothing else.
struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Result<(), Malformed> {
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    fn word(&mut self, word: &[u8]) -> Result<(), Malformed> {
        if self
            .text
            .get(self.at..)
            .is_some_and(|rest| rest.starts_with(word))
        {
            self.at += word.len();
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    /// Four hex digits, as a number.
    fn hex4(&mut self) -> Result<u32, Malformed> {
        let digits = self.text.get(self.at..self.at + 4).ok_or(Malformed)?;
        let mut unit = 0;
        for digit in digits {
            unit = unit << 4 | char::from(*digit).to_digit(16).ok_or(Malformed)?;
        }
        self.at += 4;
        Ok(unit)
    }

    /// One string, the reader at its opening quote: its raw text between the quotes, every escape
    /// checked (a `\u` surrogate must pair) but nothing decoded or copied.
    fn string(&mut self) -> Result<&'a [u8], Malformed> {
        self.eat(b'"')?;
        let start = self.at;
        loop {
            match self.peek().ok_or(Malformed)? {
                b'"' => {
                    let raw = self.text.get(start..self.at).ok_or(Malformed)?;
                    self.at += 1;
                    return Ok(raw);
                }
                b'\\' => {
                    self.at += 1;
                    match self.peek().ok_or(Malformed)? {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.at += 1,
                        b'u' => {
                            self.at += 1;
                            let unit = self.hex4()?;
                            if (0xD800..0xDC00).contains(&unit) {
                                self.word(b"\\u")?;
                                if !(0xDC00..0xE000).contains(&self.hex4()?) {
                                    return Err(Malformed);
                                }
                            } else if (0xDC00..0xE000).contains(&unit) {
                                return Err(Malformed);
                            }
                        }
                        _ => return Err(Malformed),
                    }
                }
                0x00..=0x1F => return Err(Malformed),
                _ => self.at += 1,
            }
        }
    }

    /// Digits; how many.
    fn digits(&mut self) -> usize {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - start
    }

    /// One number (JSON's grammar, any size): its raw text.
    fn number(&mut self) -> Result<&'a [u8], Malformed> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(Malformed),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if self.digits() == 0 {
                return Err(Malformed);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if self.digits() == 0 {
                return Err(Malformed);
            }
        }
        self.text.get(start..self.at).ok_or(Malformed)
    }

    /// Check one value and step past it; `depth` is the containers still allowed.
    fn skip(&mut self, depth: usize) -> Result<(), Malformed> {
        match self.peek().ok_or(Malformed)? {
            b'{' => self.container(depth, b'}', true),
            b'[' => self.container(depth, b']', false),
            b'"' => self.string().map(drop),
            b't' => self.word(b"true"),
            b'f' => self.word(b"false"),
            b'n' => self.word(b"null"),
            _ => self.number().map(drop),
        }
    }

    /// The separator after a member or element: `true` at the container's end.
    fn next_or_end(&mut self, close: u8) -> Result<bool, Malformed> {
        self.space();
        match self.peek() {
            Some(b',') => {
                self.at += 1;
                self.space();
                Ok(false)
            }
            Some(c) if c == close => {
                self.at += 1;
                Ok(true)
            }
            _ => Err(Malformed),
        }
    }

    /// An array or object, the reader at its opening bracket.
    fn container(&mut self, depth: usize, close: u8, object: bool) -> Result<(), Malformed> {
        let depth = depth.checked_sub(1).filter(|d| *d > 0).ok_or(Malformed)?;
        self.at += 1;
        self.space();
        if self.peek() == Some(close) {
            self.at += 1;
            return Ok(());
        }
        loop {
            if object {
                self.string()?;
                self.space();
                self.eat(b':')?;
                self.space();
            }
            self.skip(depth)?;
            if self.next_or_end(close)? {
                return Ok(());
            }
        }
    }

    /// The bag object, the reader at its `{`: `url` decoded into a wiping buffer, `input_budget`
    /// read, every other member checked and named.
    fn members(&mut self) -> Result<Members, Malformed> {
        let depth = DEPTH - 1;
        let mut members = Members::default();
        self.at += 1;
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(members);
        }
        loop {
            let name = decoded_name(self.string()?);
            self.space();
            self.eat(b':')?;
            self.space();
            match name.as_str() {
                URL_KEY if self.peek() == Some(b'"') => {
                    let raw = self.string()?;
                    let mut url = SecureVec::zeroed(raw.len());
                    let n = unescape(raw, &mut url);
                    url.truncate(n);
                    members.url = Some(Some(url));
                }
                URL_KEY => {
                    self.skip(depth)?;
                    members.url = Some(None);
                }
                BUDGET_KEY if matches!(self.peek(), Some(b'-' | b'0'..=b'9')) => {
                    members.budget = Some(whole_number(self.number()?));
                }
                BUDGET_KEY => {
                    self.skip(depth)?;
                    members.budget = Some(None);
                }
                _ => {
                    self.skip(depth)?;
                    members.others.insert(name);
                }
            }
            if self.next_or_end(b'}')? {
                return Ok(members);
            }
        }
    }
}

/// The largest budget a bag can mean: no buffer holds more than `isize::MAX` bytes, so a larger whole number
/// bounds nothing smaller and saturates here (as store-valkey's and store-memory's byte counts do).
const BUDGET_CAP: u64 = isize::MAX as u64;

/// A checked JSON number token as the whole number it denotes, read exactly from its digits and exponent (no
/// floating-point rounding): the schema's `integer` admits every whole number however it is written, so
/// `16777216`, `16777216.0`, `16777216e0` and `1.6777216E+7` are all 16777216. A whole number past
/// [`BUDGET_CAP`], however large its exponent, saturates there. `None` for a fraction or a negative number (`-0`
/// is 0).
fn whole_number(raw: &[u8]) -> Option<u64> {
    let (negative, unsigned) = match raw.split_first() {
        Some((&b'-', rest)) => (true, rest),
        _ => (false, raw),
    };
    let (mantissa, exponent) = match unsigned.iter().position(|b| matches!(b, b'e' | b'E')) {
        Some(at) => (unsigned.get(..at)?, unsigned.get(at + 1..)?),
        None => (unsigned, &[][..]),
    };
    let (whole, fraction) = match mantissa.iter().position(|b| *b == b'.') {
        Some(at) => (mantissa.get(..at)?, mantissa.get(at + 1..)?),
        None => (mantissa, &[][..]),
    };
    let (exponent_negative, exponent) = match exponent.split_first() {
        Some((&b'-', rest)) => (true, rest),
        Some((&b'+', rest)) => (false, rest),
        _ => (false, exponent),
    };
    // The exponent's magnitude saturates: past u64 it saturates the value or leaves a fraction all the same.
    let magnitude = exponent.iter().try_fold(0u64, |n, b| {
        let digit = char::from(*b).to_digit(10)?;
        Some(n.saturating_mul(10).saturating_add(u64::from(digit)))
    })?;
    let magnitude = i128::from(magnitude);
    // The value is the mantissa's digits (its point dropped) times 10^shift.
    let digits = || whole.iter().chain(fraction);
    let count = whole.len() + fraction.len();
    let trailing = fraction
        .iter()
        .rev()
        .chain(whole.iter().rev())
        .take_while(|b| **b == b'0')
        .count();
    if trailing == count {
        return Some(0);
    }
    if negative {
        return None;
    }
    let leading = digits().take_while(|b| **b == b'0').count();
    let significant = count - leading - trailing;
    let exponent = if exponent_negative {
        -magnitude
    } else {
        magnitude
    };
    let shift = exponent - i128::try_from(fraction.len()).ok()? + i128::try_from(trailing).ok()?;
    if shift < 0 {
        // The last significant digit is not zero, so a negative shift leaves a fraction.
        return None;
    }
    // At least 10^19, past BUDGET_CAP (and so too long to compute).
    if i128::try_from(significant).ok()? - 1 + shift >= 19 {
        return Some(BUDGET_CAP);
    }
    let mut n = 0u64;
    for b in digits().skip(leading).take(significant) {
        let digit = char::from(*b).to_digit(10)?;
        n = n.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    for _ in 0..shift {
        n = n.checked_mul(10)?;
    }
    Some(n.min(BUDGET_CAP))
}

/// Decode a checked string's raw text into `out`, which is at least as long (no escape decodes
/// longer than it is written); the bytes written.
fn unescape(raw: &[u8], out: &mut [u8]) -> usize {
    let hex = |at: usize| {
        raw.get(at..at + 4).map_or(0, |digits| {
            digits.iter().fold(0, |unit, digit| {
                unit << 4 | char::from(*digit).to_digit(16).unwrap_or(0)
            })
        })
    };
    let mut n = 0;
    let mut at = 0;
    while let Some(&byte) = raw.get(at) {
        if byte != b'\\' {
            if let Some(slot) = out.get_mut(n) {
                *slot = byte;
                n += 1;
            }
            at += 1;
            continue;
        }
        let (c, step) = match raw.get(at + 1) {
            Some(b'b') => ('\u{8}', 2),
            Some(b'f') => ('\u{c}', 2),
            Some(b'n') => ('\n', 2),
            Some(b'r') => ('\r', 2),
            Some(b't') => ('\t', 2),
            Some(b'u') => {
                let unit = hex(at + 2);
                if (0xD800..0xDC00).contains(&unit) {
                    // A checked pair: `\uD8xx\uDCxx`, the low unit's digits six bytes on.
                    let code = 0x10000 + ((unit - 0xD800) << 10) + (hex(at + 8) & 0x3FF);
                    (
                        char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER),
                        12,
                    )
                } else {
                    (
                        char::from_u32(unit).unwrap_or(char::REPLACEMENT_CHARACTER),
                        6,
                    )
                }
            }
            Some(other) => (char::from(*other), 2),
            None => break,
        };
        at += step;
        if let Some(room) = out.get_mut(n..).filter(|room| room.len() >= c.len_utf8()) {
            n += c.encode_utf8(room).len();
        }
    }
    n
}

/// A member name, decoded (names are not secret).
fn decoded_name(raw: &[u8]) -> String {
    let mut out = vec![0; raw.len()];
    let n = unescape(raw, &mut out);
    out.truncate(n);
    String::from_utf8(out).unwrap_or_default()
}

/// Read the bag: one JSON document, an object or the kind it is instead.
fn read_bag(bytes: &[u8]) -> Result<Top, Malformed> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Malformed)?
        .as_bytes();
    let mut reader = Reader { text, at: 0 };
    reader.space();
    let top = match reader.peek().ok_or(Malformed)? {
        b'{' => Top::Object(reader.members()?),
        b'[' => {
            reader.skip(DEPTH)?;
            Top::Other("an array")
        }
        b'"' => {
            reader.string()?;
            Top::Other("a string")
        }
        b't' | b'f' => {
            reader.skip(DEPTH)?;
            Top::Other("a boolean")
        }
        b'n' => {
            reader.skip(DEPTH)?;
            Top::Other("null")
        }
        _ => {
            reader.number()?;
            Top::Other("a number")
        }
    };
    reader.space();
    if reader.at == text.len() {
        Ok(top)
    } else {
        Err(Malformed)
    }
}

/// Reads the bag.
///
/// # Errors
/// REFUSED R_CONFIG: malformed JSON, a bag that is not an object, a `url` that is missing, not a string or empty,
/// or an `input_budget` that is not a positive integer. No text quotes the URL.
pub(crate) fn settle(bytes: &[u8]) -> Result<Settled, Fail> {
    let bag = match read_bag(bytes) {
        Ok(Top::Object(members)) => members,
        Ok(Top::Other(kind)) => {
            return Err(config(format!(
                "invalid mysql store config: expected a JSON object, got {kind}"
            )))
        }
        Err(Malformed) => {
            return Err(config(
                "invalid mysql store config: the settings are not valid JSON",
            ))
        }
    };
    let Members {
        url,
        budget: supplied,
        others: dropped,
    } = bag;
    let url = match url {
        Some(Some(text)) if !std::str::from_utf8(&text).is_ok_and(|t| t.trim().is_empty()) => text,
        Some(Some(_)) => return Err(config("settings.url must not be empty")),
        Some(None) => return Err(config("settings.url must be a string")),
        None => {
            return Err(config(
                "settings.url is required: the mysql:// URL of the server",
            ))
        }
    };
    let mut supplied = match supplied {
        None => None,
        Some(v) => Some(
            v.filter(|n| *n > 0)
                .ok_or_else(|| config("settings.input_budget must be a positive integer"))?,
        ),
    };
    let mut report: Vec<String> = dropped
        .iter()
        .map(|key| {
            format!(
                "removed settings.{}: busbar 1.5.5's mysql store never read it",
                key.escape_debug()
            )
        })
        .collect();
    // u1 (designer 1, STORE-ATOMIC-POINTS): a bag carrying a key 1.6 drops is a 1.5.x bag. Its budget under `max_out`
    // is dropped with its line and the bag gains the default, so an upgraded config always opens; a current bag
    // keeps what it says and `budget_floor` refuses it.
    let max_out = crate::engine::REPLY_BYTES;
    if let Some(n) =
        supplied.filter(|n| !dropped.is_empty() && usize::try_from(*n).is_ok_and(|n| n < max_out))
    {
        report.push(format!(
            "removed settings.{BUDGET_KEY}: {n} is below this store's max_out {max_out}, so the upgraded bag takes \
             the default"
        ));
        supplied = None;
    }
    let budget = supplied.unwrap_or(INPUT_BUDGET);
    if supplied.is_none() {
        report.push(format!(
            "added settings.input_budget: {INPUT_BUDGET} (1.6.0 requires an explicit input budget)"
        ));
    }
    let budget_size = usize::try_from(budget)
        .map_err(|_| config("settings.input_budget does not fit this platform"))?;
    let canonical = if report.is_empty() {
        None
    } else {
        let text =
            std::str::from_utf8(&url).map_err(|_| config("settings.url must be a string"))?;
        Some(canonical_bag(text, budget)?)
    };
    Ok(Settled {
        url,
        budget: budget_size,
        canonical,
        report,
    })
}

/// B1 (STORE-ATOMIC, lane 1A): the store's declared `max_out` is the ONE commit bound core sizes a commit by
/// (row 12b, S5 (a)), so an instance input budget under it would refuse, R_INVALID for ever, a commit core is
/// entitled to send: `open` refuses such a budget, naming both numbers. The default ([`INPUT_BUDGET`]) is above it.
///
/// # Errors
/// REFUSED R_CONFIG: a budget below `max_out`.
pub(crate) fn budget_floor(budget: usize) -> Result<(), Fail> {
    let max_out = crate::engine::REPLY_BYTES;
    if budget < max_out {
        return Err(config(format!(
            "{BUDGET_KEY} {budget} is below this store's max_out {max_out}: core sizes one commit up to max_out, so \
             a smaller input budget would refuse it; set {BUDGET_KEY} to at least {max_out} or omit it"
        )));
    }
    Ok(())
}

/// The canonical bag's leading bytes, up to the budget's digits, and the bytes between them and the URL.
const BAG_HEAD: &[u8] = br#"{"input_budget":"#;
const BAG_URL: &[u8] = br#","url":"#;

/// The canonical bag's exact allocation for a URL of `url_len` bytes: the head, the most digits a u64
/// has (20), the URL key, the most sonic-rs reserves to write one string (`len * 6 + 32 + 3`, its
/// `write_string_fast`), and the closing `}`. `None` on overflow.
fn canonical_cap(url_len: usize) -> Option<usize> {
    url_len
        .checked_mul(6)?
        .checked_add(32 + 3)?
        .checked_add(BAG_HEAD.len() + 20 + BAG_URL.len() + 1)
}

/// The canonical bag `{"input_budget":N,"url":"..."}` (the key order and compact spacing it always had),
/// written into ONE presized allocation that a [`SecureVec`] then adopts without a copy: sonic-rs only
/// reserves, which never reallocates while the room is there, so the escaped URL lives in exactly that
/// allocation and is wiped when the bag drops.
///
/// # Errors
/// REFUSED R_CONFIG when the size overflows, the memory is not there, or the URL cannot be written.
fn canonical_bag(url: &str, budget: u64) -> Result<SecureVec, Fail> {
    let refused = || config("invalid mysql store config");
    let cap = canonical_cap(url.len()).ok_or_else(refused)?;
    let mut out: Vec<u8> = Vec::new();
    out.try_reserve_exact(cap).map_err(|_| refused())?;
    out.extend_from_slice(BAG_HEAD);
    out.extend_from_slice(budget.to_string().as_bytes());
    out.extend_from_slice(BAG_URL);
    if sonic_rs::to_writer(&mut out, url).is_err() {
        drop(SecureVec::from(out));
        return Err(refused());
    }
    out.push(b'}');
    Ok(SecureVec::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::fail::refused;
    use serde_json::Value;

    const URL: &str = "mysql://u:p@127.0.0.1/db";

    /// busbar#463: the bag's own reader refuses as malformed exactly the documents the serde_json
    /// reading refused (serde_json is a dev-dependency only to prove this).
    #[test]
    fn the_bag_reader_refuses_exactly_what_serde_json_refused() {
        let nested = |n: usize| {
            format!(
                r#"{{"url":"{URL}","x":{}{}}}"#,
                "[".repeat(n),
                "]".repeat(n)
            )
            .into_bytes()
        };
        let mut docs: Vec<Vec<u8>> = [
            r#"{"url":"mysql://u:p@h/db"}"#,
            " \t\r\n{\"url\":\"x\"} \n",
            r#"{"url":"x",}"#,
            r#"{"url":"x"} x"#,
            r#"{"url":"x"}{}"#,
            r#"{"url":"a\qb"}"#,
            r#"{"url":"\ud800"}"#,
            r#"{"url":"\udc00"}"#,
            r#"{"url":"\ud800\u0041"}"#,
            r#"{"url":"\ud83d\ude00"}"#,
            r#"{"url":"\u00G0"}"#,
            "{\"url\":\"a\tb\"}",
            r#"{"url":"x","n":01}"#,
            r#"{"url":"x","n":-}"#,
            r#"{"url":"x","n":1.}"#,
            r#"{"url":"x","n":1e}"#,
            r#"{"url":"x","n":.5}"#,
            r#"{"url":"x","n":-0.5E+10}"#,
            r#"{"url":"x","t":tru}"#,
            r#"{"url":"x","a":[1,2,]}"#,
            r#"{"url":"x" "b":1}"#,
            r#"{"url":"x","o":{"k":}}"#,
            r#"{"url":"x","o":{"k":1,"k":[true,false,null,"s",{}]}}"#,
            r#"{"\u0075rl":"x"}"#,
            r#"{url:"x"}"#,
            "",
            "   ",
            "nope",
            "[1]",
            "\"s\"",
            "7",
            "null",
            "true",
            "{}",
        ]
        .iter()
        .map(|doc| doc.as_bytes().to_vec())
        .collect();
        docs.push(b"{\"url\":\"\xff\"}".to_vec());
        docs.push(b"\xef\xbb\xbf{\"url\":\"x\"}".to_vec());
        docs.push(nested(126));
        docs.push(nested(127));
        for doc in docs {
            let theirs = serde_json::from_slice::<Value>(&doc).is_ok();
            let ours = settle(&doc).map_or_else(|e| !e.text().contains("not valid JSON"), |_| true);
            assert_eq!(ours, theirs, "{}", String::from_utf8_lossy(&doc));
        }
    }

    /// busbar#463: the reader decodes every escape of the URL and of a member name.
    #[test]
    fn the_bag_reader_decodes_the_url_and_member_names() {
        let s = settle(
            br#" { "\u0075rl" : "mysql:\/\/u:p\u00e9\ud83d\ude00\"\\\b\f\n\r\t@h\/db" , "p\u006f\u006fl" : [1, -0.5e+3, {"a": null}] } "#,
        )
        .unwrap();
        assert_eq!(
            s.url.as_slice(),
            "mysql://u:p\u{e9}\u{1F600}\"\\\u{8}\u{c}\n\r\t@h/db".as_bytes()
        );
        assert_eq!(
            s.report[0],
            "removed settings.pool: busbar 1.5.5's mysql store never read it"
        );
        let s = settle(br#"{"url":"a","url":"b","input_budget":"x","input_budget":5}"#).unwrap();
        assert_eq!((s.url.as_slice(), s.budget), (&b"b"[..], 5));
    }

    fn bag(json: &str) -> Vec<u8> {
        json.as_bytes().to_vec()
    }

    #[test]
    fn a_current_bag_is_canonical_and_reports_nothing() {
        let s = settle(&bag(&format!(
            r#"{{"url":"{URL}","input_budget":1048576}}"#
        )))
        .unwrap();
        assert_eq!(s.url.as_slice(), URL.as_bytes());
        assert_eq!(s.budget, 1_048_576);
        assert!(s.canonical.is_none() && s.report.is_empty());
    }

    #[test]
    fn a_1_5_5_bag_keeps_url_drops_the_rest_and_gains_the_input_budget() {
        let s = settle(&bag(&format!(
            r#"{{"url":"{URL}","pool_size":8,"dropped_key":"x"}}"#
        )))
        .unwrap();
        assert_eq!(s.budget, 67_108_864);
        assert_eq!(
            s.report,
            [
                "removed settings.dropped_key: busbar 1.5.5's mysql store never read it",
                "removed settings.pool_size: busbar 1.5.5's mysql store never read it",
                "added settings.input_budget: 67108864 (1.6.0 requires an explicit input budget)",
            ]
        );
        let canonical: Value = serde_json::from_slice(s.canonical.as_deref().unwrap()).unwrap();
        assert_eq!(
            canonical,
            serde_json::json!({"url": URL, "input_budget": 67_108_864u64})
        );
        // The canonical form is a fixed point.
        let again = settle(s.canonical.as_deref().unwrap()).unwrap();
        assert!(again.canonical.is_none() && again.report.is_empty());
    }

    /// DES-store-zeroizing-residual T2b: the canonical bag's exact bytes (key order, spacing and the
    /// string escapes), for the plain 1.5.5 URL and for a URL holding `"`, `\` and U+0001, written
    /// out as literals so the test needs no serializer of its own.
    #[test]
    fn the_canonical_bag_bytes_are_exact() {
        let s = settle(&bag(&format!(r#"{{"url":"{URL}","pool_size":8}}"#))).unwrap();
        assert_eq!(
            s.canonical.as_deref(),
            Some(&br#"{"input_budget":67108864,"url":"mysql://u:p@127.0.0.1/db"}"#[..])
        );
        let s = settle(&bag(
            r#"{"url":"mysql://u:p\"q\\r\u0001@127.0.0.1/db","pool_size":8}"#,
        ))
        .unwrap();
        assert_eq!(
            s.canonical.as_deref(),
            Some(&br#"{"input_budget":67108864,"url":"mysql://u:p\"q\\r\u0001@127.0.0.1/db"}"#[..])
        );
    }

    /// DES-store-zeroizing-residual T2 (#24): the settled URL and the canonical bag are SDK
    /// `SecureVec`s.
    #[test]
    fn the_settled_url_and_canonical_bag_are_sdk_secure_vecs() {
        use busbar_plugin_sdk::secure::SecureVec;
        let s = settle(&bag(&format!(r#"{{"url":"{URL}","pool_size":8}}"#))).unwrap();
        let url: &SecureVec = &s.url;
        assert_eq!(url.as_slice(), URL.as_bytes());
        let canonical: Option<&SecureVec> = s.canonical.as_ref();
        assert!(canonical.is_some());
    }

    /// DES-store-zeroizing-residual T2c (#24): the canonical bag is written into the one allocation
    /// sized up front (16 + 20 + 7 + (24 * 6 + 35) + 1 = 223 for the 24-byte URL); a regrowth, which
    /// would leave an unwiped copy behind, would change the capacity.
    #[test]
    fn the_canonical_bag_never_regrows() {
        let s = settle(&bag(&format!(r#"{{"url":"{URL}","pool_size":8}}"#))).unwrap();
        assert_eq!(URL.len(), 24);
        assert_eq!(canonical_cap(URL.len()), Some(223));
        assert_eq!(s.canonical.as_ref().map(SecureVec::capacity), Some(223));
    }

    #[test]
    fn a_bad_bag_is_refused_as_config_without_quoting_the_url() {
        for json in [
            "{}",
            r#"{"url":""}"#,
            r#"{"url":7}"#,
            &format!(r#"{{"url":"{URL}","input_budget":0}}"#),
            &format!(r#"{{"url":"{URL}","input_budget":"big"}}"#),
            "[1]",
            "nope",
        ] {
            let e = settle(&bag(json)).err().expect(json);
            assert_eq!(e.code(), refused::R_CONFIG, "{json}");
            assert!(!e.text().contains("u:p@"), "{json}: {}", e.text());
        }
    }

    #[test]
    fn the_schema_accepts_every_bag_open_accepts() {
        let schema: Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        for json in [
            format!(r#"{{"url":"{URL}"}}"#),
            format!(r#"{{"url":"{URL}","input_budget":16777216}}"#),
            format!(r#"{{"url":"{URL}","dropped_key":"x","pool_size":3}}"#),
            // u1: a 1.5.x bag's budget under max_out is dropped at settle, so the upgraded bag opens.
            format!(r#"{{"url":"{URL}","dropped_key":"x","input_budget":4096}}"#),
        ] {
            let v: Value = serde_json::from_str(&json).unwrap();
            assert!(validator.is_valid(&v), "{json}");
            // What `open` runs: settle, then the floor (B1); `check` runs the same (k1).
            let opens = settle(json.as_bytes()).and_then(|s| budget_floor(s.budget));
            assert!(opens.is_ok(), "{json}");
        }
        for json in [
            r#"{}"#,
            r#"{"url":7}"#,
            r#"{"url":"x","input_budget":0}"#,
            r#"{"url":"   "}"#,
            r#"{"url":"x","input_budget":4096}"#,
            r#"{"url":"x","input_budget":16777215}"#,
        ] {
            let v: Value = serde_json::from_str(json).unwrap();
            assert!(!validator.is_valid(&v), "{json}");
            let opens = settle(json.as_bytes()).and_then(|s| budget_floor(s.budget));
            assert!(opens.is_err(), "{json}");
        }
    }

    /// B1 (STORE-ATOMIC, lane 1A): `open` refuses an input budget below the store's declared `max_out` (the one
    /// commit bound core sizes a commit by, 16 MiB), R_CONFIG naming both numbers. `max_out` itself opens, and so does
    /// the default: a bag without `input_budget` (a 1.5.5 bag included) settles to 64 MiB.
    #[test]
    fn a_budget_below_max_out_is_refused_naming_both_numbers_and_the_defaults_open() {
        let max_out = crate::engine::REPLY_BYTES;
        assert_eq!(max_out, 16 << 20, "the declared max_out");
        let below = budget_floor(max_out - 1);
        assert!(below.is_err(), "a budget one byte under max_out is refused");
        let fail = below.expect_err("asserted above");
        assert_eq!(fail.code(), refused::R_CONFIG);
        assert_eq!(
            fail.text(),
            "input_budget 16777215 is below this store's max_out 16777216: core sizes one commit up to max_out, so \
             a smaller input budget would refuse it; set input_budget to at least 16777216 or omit it"
        );
        assert!(budget_floor(max_out).is_ok(), "a budget of max_out opens");
        for json in [
            format!(r#"{{"url":"{URL}"}}"#),
            format!(r#"{{"url":"{URL}","dropped_key":"x","pool_size":3}}"#),
        ] {
            let settled = settle(json.as_bytes()).unwrap();
            assert_eq!(settled.budget, 67_108_864, "{json}");
            assert!(
                budget_floor(settled.budget).is_ok(),
                "the default budget opens: {json}"
            );
        }
    }
    /// u1 (designer 1, STORE-ATOMIC-POINTS 21:44): a 1.5.x bag's budget under `max_out` is dropped at settle with its
    /// log line, so an upgraded config always opens. A bag carrying a key 1.6 drops is a 1.5.x bag; its budget under
    /// `max_out` goes with one line naming the key and both numbers, and the bag gains the default, as a bag without
    /// one does. A current bag's budget under `max_out` is not dropped: `open` refuses it (B1).
    #[test]
    fn a_1_5_x_bags_budget_under_max_out_is_dropped_with_its_line_and_the_bag_opens() {
        let s = settle(&bag(&format!(
            r#"{{"url":"{URL}","dropped_key":"x","input_budget":4096}}"#
        )))
        .unwrap();
        assert_eq!(
            s.budget, 67_108_864,
            "the 1.5.x bag's budget under max_out is dropped"
        );
        assert_eq!(
            s.report,
            [
                "removed settings.dropped_key: busbar 1.5.5's mysql store never read it",
                "removed settings.input_budget: 4096 is below this store's max_out 16777216, so the upgraded bag \
                 takes the default",
                "added settings.input_budget: 67108864 (1.6.0 requires an explicit input budget)",
            ]
        );
        assert_eq!(
            s.canonical.as_deref(),
            Some(&br#"{"input_budget":67108864,"url":"mysql://u:p@127.0.0.1/db"}"#[..])
        );
        assert!(budget_floor(s.budget).is_ok(), "the upgraded bag opens");
        let again = settle(s.canonical.as_deref().unwrap()).unwrap();
        assert!(again.canonical.is_none() && again.report.is_empty());
        // max_out itself stays.
        let at = settle(&bag(&format!(
            r#"{{"url":"{URL}","dropped_key":"x","input_budget":16777216}}"#
        )))
        .unwrap();
        assert_eq!(at.budget, 16_777_216);
        // A current bag keeps what it says, and open's floor refuses it.
        let current = settle(&bag(&format!(r#"{{"url":"{URL}","input_budget":4096}}"#))).unwrap();
        assert_eq!(current.budget, 4096);
        assert!(budget_floor(current.budget).is_err());
    }

    /// s1 (designer 1, STORE-ATOMIC-POINTS 21:44): the schema's minimum for `input_budget` equals `max_out`, pinned to
    /// the const `open`'s floor reads. It is stated for a current bag (only `url` and `input_budget`); a 1.5.x bag
    /// keeps the positive minimum, because settle drops its budget under `max_out` and the upgraded bag opens (u1),
    /// and core validates the bag against this schema before `open`.
    #[test]
    fn the_schema_minimum_for_a_current_bag_is_max_out() {
        let schema: Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
        assert_eq!(
            schema["then"]["properties"]["input_budget"]["minimum"],
            serde_json::json!(crate::engine::REPLY_BYTES),
            "a current bag's input_budget minimum is max_out"
        );
        assert_eq!(
            schema["if"],
            serde_json::json!({"propertyNames": {"enum": ["url", "input_budget"]}}),
            "the max_out minimum binds every bag that holds only the keys 1.6 reads"
        );
    }

    /// #28: a whole number settles however it is written (a fraction of zeros, an exponent, past u64: saturated);
    /// a fraction, a negative number, zero in any spelling, or a value that is no number is refused at settle.
    #[test]
    fn non_u64_or_non_positive_input_budgets_are_refused() {
        for (raw_budget, budget) in [
            ("16777216.0", 16_777_216),
            ("1e7", 10_000_000),
            ("18446744073709551616", isize::MAX as usize),
        ] {
            let doc = format!(r#"{{"url":"{URL}","input_budget":{raw_budget}}}"#);
            match settle(doc.as_bytes()) {
                Ok(s) => assert_eq!(s.budget, budget, "{raw_budget}"),
                Err(err) => panic!("input_budget {raw_budget} settles: {}", err.text()),
            }
        }
        for raw_budget in [
            "-1",
            "-16777216",
            "-1.6777216e7",
            "0",
            "-0",
            "0.0",
            "0e999",
            "0.5",
            "16777216.5",
            "16777216.00000000000000001",
            "9007199254740992.5",
            "1e-1",
            "16777216000001e-6",
            "null",
            "\"16777216\"",
        ] {
            let doc = format!(r#"{{"url":"{URL}","input_budget":{raw_budget}}}"#);
            let err = match settle(doc.as_bytes()) {
                Err(err) => err,
                Ok(_) => panic!("expected R_CONFIG refusal for input_budget {raw_budget}"),
            };
            assert_eq!(err.code(), refused::R_CONFIG, "{raw_budget}");
            assert!(!err.text().contains("u:p@"), "{raw_budget}: {}", err.text());
        }
    }

    /// #28: every spelling of a whole number reads exactly as that number (no floating-point rounding), and one past
    /// `isize::MAX`, however large, saturates there.
    #[test]
    fn a_whole_number_budget_reads_exactly_in_every_spelling_and_saturates() {
        let cap = isize::MAX as u64;
        for (raw, n) in [
            ("16777216", 16_777_216),
            ("16777216.0", 16_777_216),
            ("16777216e0", 16_777_216),
            ("16777216E+0", 16_777_216),
            ("1.6777216e7", 16_777_216),
            ("1.6777216E+7", 16_777_216),
            ("167772160e-1", 16_777_216),
            ("167772160.000e-1", 16_777_216),
            ("0.016777216e9", 16_777_216),
            // Past f64's exact integers; saturates at a 32-bit target's cap.
            ("9007199254740993.0", 9_007_199_254_740_993u64.min(cap)),
            ("9223372036854775807", cap),
            ("9223372036854775808", cap),
            ("18446744073709551615", cap),
            ("18446744073709551616", cap),
            ("1e30", cap),
            ("1e400", cap),
            ("1e99999999999999999999999", cap),
        ] {
            assert_eq!(whole_number(raw.as_bytes()), Some(n), "{raw}");
        }
        for raw in [
            "1.5",
            "1e-1",
            "9007199254740992.5",
            "9007199254740993.5",
            "16777216.00000000000000001",
            "1e-99999999999999999999999",
        ] {
            assert_eq!(whole_number(raw.as_bytes()), None, "{raw}");
        }
        assert_eq!(whole_number(b"-0.0e5"), Some(0));
    }

    /// #28 (ASSERTION-MIGRATION: the schema and `open` give one verdict): on a representative set of JSON spellings
    /// of `input_budget`, each within the locked `jsonschema` crate's precision, the published schema admits a form
    /// exactly when `open` accepts it: whole numbers written with a fraction or an exponent (the schema's `integer`
    /// admits them) and integers past u64 (the schema names no maximum). This is not every number form.
    ///
    /// Why only these: the dev-only `jsonschema` crate reads numbers as `f64` (its `arbitrary-precision` feature
    /// needs `num-bigint`, which the locked build does not carry), so on a form whose fraction or exponent needs
    /// more than `f64`'s 53-bit mantissa it would judge a rounded number, not the one written. Those edge cases
    /// (`9007199254740992.5`, `16777216.00000000000000001`, `1e400`, ...) are asserted directly against
    /// `whole_number` and `settle` instead, in `a_whole_number_budget_reads_exactly_in_every_spelling_and_saturates`
    /// and `non_u64_or_non_positive_input_budgets_are_refused`.
    #[test]
    fn the_schema_and_open_give_one_verdict_on_representative_input_budget_forms_within_f64() {
        let schema: Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
        let validator = jsonschema::validator_for(&schema).unwrap();
        for (raw, admitted) in [
            ("16777216", true),
            ("16777216.0", true),
            ("16777216e0", true),
            ("1.6777216e7", true),
            ("1.6777216E+7", true),
            ("167772160e-1", true),
            ("67108864.000", true),
            ("18446744073709551615", true),
            ("18446744073709551616", true),
            ("1e30", true),
            ("16777215.0", false),
            ("16777216.5", false),
            ("1e7", false),
            ("0.0", false),
            ("-0", false),
            ("-16777216", false),
        ] {
            let json = format!(r#"{{"url":"{URL}","input_budget":{raw}}}"#);
            let v: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(validator.is_valid(&v), admitted, "the schema on {raw}");
            // What `open` runs: settle, then the floor (B1); `check` runs the same (k1).
            let opens = settle(json.as_bytes()).and_then(|s| budget_floor(s.budget));
            assert_eq!(opens.is_ok(), admitted, "open on {raw}");
        }
    }
}
