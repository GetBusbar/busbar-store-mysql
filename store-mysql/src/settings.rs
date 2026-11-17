// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SETTINGS BAG, and its bag rule (MIGRATE-ON-BOOT §A5 settings; IF §7.2 round 31): `open` and `check` accept
//! the current bag and a 1.5.5 one. The current bag is `{"url": "mysql://...", "input_budget": N}`. 1.5.5 read
//! only `url`: every other key it carried is dropped with one report line naming it (never its value), and the
//! `input_budget` 1.6 requires is added (64 MiB). A bag that was canonical settles to nothing, so a second `open`
//! of the returned CONFIG is a fixed point.

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::secure::SecureVec;
use serde_json::Value;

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

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

/// Reads the bag.
///
/// # Errors
/// REFUSED R_CONFIG: malformed JSON, a bag that is not an object, a `url` that is missing, not a string or empty,
/// or an `input_budget` that is not a positive integer. No text quotes the URL.
pub(crate) fn settle(bytes: &[u8]) -> Result<Settled, Fail> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| config("invalid mysql store config: the settings are not valid JSON"))?;
    let Value::Object(mut bag) = value else {
        return Err(config(format!(
            "invalid mysql store config: expected a JSON object, got {}",
            kind_of(&value)
        )));
    };
    let url = match bag.remove(URL_KEY) {
        Some(Value::String(text)) if !text.trim().is_empty() => SecureVec::from(text.into_bytes()),
        Some(Value::String(text)) => {
            drop(SecureVec::from(text.into_bytes()));
            return Err(config("settings.url must not be empty"));
        }
        Some(_) => return Err(config("settings.url must be a string")),
        None => {
            return Err(config(
                "settings.url is required: the mysql:// URL of the server",
            ))
        }
    };
    let supplied = match bag.remove(BUDGET_KEY) {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|n| *n > 0)
                .ok_or_else(|| config("settings.input_budget must be a positive integer"))?,
        ),
    };
    let mut dropped: Vec<String> = bag.keys().cloned().collect();
    dropped.sort();
    let mut report: Vec<String> = dropped
        .iter()
        .map(|key| {
            format!(
                "removed settings.{}: busbar 1.5.5's mysql store never read it",
                key.escape_debug()
            )
        })
        .collect();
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
    use busbar_plugin_abi::fail::refused;

    const URL: &str = "mysql://u:p@127.0.0.1/db";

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
            r#"{{"url":"{URL}","pool_size":8,"license_key":"x"}}"#
        )))
        .unwrap();
        assert_eq!(s.budget, 67_108_864);
        assert_eq!(
            s.report,
            [
                "removed settings.license_key: busbar 1.5.5's mysql store never read it",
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
        use busbar_plugin_abi::secure::SecureVec;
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
            format!(r#"{{"url":"{URL}","input_budget":4096}}"#),
            format!(r#"{{"url":"{URL}","license_key":"x","pool_size":3}}"#),
        ] {
            let v: Value = serde_json::from_str(&json).unwrap();
            assert!(validator.is_valid(&v), "{json}");
            assert!(settle(json.as_bytes()).is_ok(), "{json}");
        }
        for json in [r#"{}"#, r#"{"url":7}"#, r#"{"url":"x","input_budget":0}"#] {
            let v: Value = serde_json::from_str(json).unwrap();
            assert!(!validator.is_valid(&v), "{json}");
        }
    }
}
