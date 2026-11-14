// SPDX-License-Identifier: Apache-2.0
use super::{Bytes, PasswordAt};
use busbar_contract::secure::SecureVec;
type Found = (Bytes, PasswordAt);
const TWO: &str = "a URL with one password (userinfo or `password=`, not both)";
const NO_ROOM: &str = "no memory for the credential URL's password";

pub(super) fn split_url(
    text: &str,
    scheme_end: usize,
    query: bool,
    public: &mut String,
) -> Result<Option<Found>, &'static str> {
    let head = &text[..scheme_end + 3];
    let rest = &text[scheme_end + 3..];
    let pre_query = rest.find('?').unwrap_or(rest.len());
    let strict = rest[..pre_query].rfind('@');
    let at = strict.or_else(|| {
        rest.rfind('@')
            .filter(|&a| !rest[..a].contains('/') && rest[..a].contains(':'))
    });
    let userinfo_at = match at {
        Some(a) if strict.is_some() && !rest[..a].contains(['/', '#']) => PasswordAt::Userinfo,
        _ => PasswordAt::UserinfoUnencoded,
    };
    public.reserve(text.len());
    public.push_str(head);
    let mut password = None;
    let after = match at {
        Some(a) => {
            let userinfo = &rest[..a];
            match userinfo.split_once(':') {
                Some((user, pass)) => {
                    password = Some((decode(pass)?, userinfo_at));
                    public.push_str(user);
                    public.push('@');
                }
                None => {
                    public.push_str(userinfo);
                    public.push('@');
                }
            }
            &rest[a + 1..]
        }
        None => rest,
    };
    match after.split_once('?').filter(|_| query) {
        None => public.push_str(after),
        Some((path, query)) => {
            public.push_str(path);
            let (fragment_free, fragment) = match query.split_once('#') {
                Some((q, f)) => (q, Some(f)),
                None => (query, None),
            };
            // The kept pairs are written straight into `public`, joined by `&` after a `?`.
            let mut first = true;
            for pair in fragment_free.split('&') {
                let named = match pair.split_once('=') {
                    Some((key, value)) => match decode_form(key)?.as_slice() {
                        b"password" => Some(("password", value)),
                        b"pass" => Some(("pass", value)),
                        _ => None,
                    },
                    None => None,
                };
                if let Some((name, v)) = named {
                    if password.is_some() {
                        return Err(TWO);
                    }
                    password = Some((decode_form(v)?, PasswordAt::Query(name)));
                } else {
                    public.push(if first { '?' } else { '&' });
                    public.push_str(pair);
                    first = false;
                }
            }
            if let Some(f) = fragment {
                public.push('#');
                public.push_str(f);
            }
        }
    }
    Ok(password)
}

fn hex(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Form decoding: each `+` reads as a space, then `%XX` escapes decode.
fn decode_form(s: &str) -> Result<Bytes, &'static str> {
    decode_with(s, true)
}

fn decode(s: &str) -> Result<Bytes, &'static str> {
    decode_with(s, false)
}

fn decode_with(s: &str, plus_is_space: bool) -> Result<Bytes, &'static str> {
    let b = s.as_bytes();
    // Decoding never lengthens the text: the exact room up front, so the buffer never grows.
    let mut out = SecureVec::with_capacity(b.len()).map_err(|_| NO_ROOM)?;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h << 4 | l).map_err(|_| NO_ROOM)?;
                i += 3;
                continue;
            }
        }
        let byte = if plus_is_space && b[i] == b'+' {
            b' '
        } else {
            b[i]
        };
        out.push(byte).map_err(|_| NO_ROOM)?;
        i += 1;
    }
    Ok(out)
}
