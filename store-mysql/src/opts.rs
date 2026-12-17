// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CONNECTION OPTIONS: the `mysql://user:pass@host:port/db?key=value` URL the operator configures, read once
//! into what a connection needs. Core hands the plugin the resolved URL text (the `url` position is a reference
//! position, `Describe::ref_path`); the password is kept only in a [`SecureVec`] buffer, and no refusal text here
//! quotes any part of the URL (a parameter name can be the tail of an unencoded password).
//!
//! The URL is split here, in place, over one wiping copy of its text (busbar#463): a general URL parser
//! (`url::Url`) keeps the whole URL, password included, in a serialization `String` and its query pairs in
//! plain `String`s, all dropped unwiped. The split reads every part as `url::Url` read a non-special URL
//! (WHATWG), which the tests check against it.

use std::fmt;
use std::fmt::Write as _;

use busbar_plugin_sdk::secure::SecureVec;

/// A URL the store refuses, in words that quote nothing of it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct OptsError(pub(crate) &'static str);

impl fmt::Display for OptsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

pub(crate) const WITHHELD: &str =
    "mysql store: invalid URL (its text is withheld: the URL carries a password; \
     percent-encode `?`, `@`, `/` and `:` inside it)";
const NOT_MYSQL: &str = "mysql store: the URL scheme must be mysql://";
const NO_HOST: &str = "mysql store: the URL names no host (or `?socket=`)";
/// Every store statement names its tables unqualified, in the session's database: a URL without one would pass
/// every check and fail only at the first statement, as a server error.
const NO_DATABASE: &str =
    "mysql store: the URL names no database (write it as the path: mysql://user@host/<database>)";
const TLS_PARAMETER: &str = "mysql store: TLS is chosen only by ssl-mode (REQUIRED, VERIFY_CA, VERIFY_IDENTITY \
     or DISABLED); busbar's connector secures the connection and verifies the server against advanced.tls";
const HOST_OWNED: &str =
    "mysql store: this URL parameter belongs to the connection the host's connector owns \
     (its sockets, pooling, health checks and timeouts), so it could never apply";
const UNKNOWN_PARAMETER: &str =
    "mysql store: an unknown URL parameter (its name is withheld: it can be the \
     tail of an unencoded password)";
const BAD_VALUE: &str =
    "mysql store: a URL parameter has an invalid value (withheld: it can be the tail of an \
     unencoded password)";
const OLD_PASSWORD: &str =
    "mysql store: secure_auth=false is not supported: the pre-4.1 mysql_old_password \
     scramble is gone from busbar 1.6";
const COMPRESSION: &str = "mysql store: compress is not supported by busbar 1.6's connection layer";
const PACKET_RANGE: &str =
    "mysql store: max_allowed_packet must be between 1024 and 1073741824 bytes";
/// `ssl-mode=PREFERRED` (TRANSPORT-SECURITY-POLICY §5, BUSBAR-3142 in this store's range).
const PREFERRED_REFUSED: &str = "BUSBAR-3142: ssl-mode=PREFERRED is opportunistic: it falls back \
     to plaintext without telling anyone, which busbar never does. Set ssl-mode=REQUIRED (busbar \
     verifies the server against advanced.tls), or set ssl-mode=DISABLED and add this line to \
     this instance's block: insecure_transport: { accept: plaintext, reason: \"<why this is \
     acceptable>\" }";
/// A verifying `ssl-mode` with `socket=`: busbar's connector has no TLS on a unix socket.
const TLS_OVER_A_SOCKET: &str = "mysql store: TLS is not supported over a unix socket (socket=): busbar's \
     connector has no TLS on one. Remove ssl-mode to connect over the socket in plaintext, or reach the \
     server over TCP with TLS";

/// MySQL's smallest and largest `max_allowed_packet`.
const MAX_PACKET_FLOOR: usize = 1024;
const MAX_PACKET_CEILING: usize = 1 << 30;

/// What a connection needs, from the URL.
pub(crate) struct Opts {
    pub(crate) user: Option<String>,
    pub(crate) password: SecureVec,
    pub(crate) db_name: Option<String>,
    /// The name TLS verifies the server against: the URL's host.
    pub(crate) sni: String,
    /// TLS in band (TLS_INBAND): the SSLRequest, then the host's verified upgrade. On for no `ssl-mode` and for
    /// REQUIRED, VERIFY_CA and VERIFY_IDENTITY; off for DISABLED and a unix socket.
    pub(crate) tls: bool,
    /// Whether the connection is a unix socket (`socket=`).
    pub(crate) socket: bool,
    pub(crate) enable_cleartext_plugin: bool,
    /// The operator's pin of the server's RSA public key: SHA-256 of its DER SubjectPublicKeyInfo.
    pub(crate) rsa_pin: Option<[u8; 32]>,
    pub(crate) max_allowed_packet: Option<usize>,
    /// What the OPEN Need dials: `host:port`, or `unix:<path>`.
    pub(crate) dial: String,
}

impl fmt::Debug for Opts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opts")
            .field("user", &self.user)
            .field("db_name", &self.db_name)
            .field("dial", &self.dial)
            .finish_non_exhaustive()
    }
}

/// The URL password, percent-decoded in place into a wiping buffer: decoding never lengthens it, so
/// the buffer is sized once and truncated to what was written.
fn decoded_password(p: &str) -> SecureVec {
    let mut out = SecureVec::zeroed(p.len());
    let mut n = 0;
    for (slot, b) in out.iter_mut().zip(percent_encoding::percent_decode_str(p)) {
        *slot = b;
        n += 1;
    }
    out.truncate(n);
    out
}

fn decoded(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

fn decoded_checked(s: &str, bad: impl Fn(&'static str) -> OptsError) -> Result<String, OptsError> {
    let out = decoded(s);
    if out.contains('\0') {
        return Err(bad(BAD_VALUE));
    }
    Ok(out)
}

fn hex32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(value.as_bytes().chunks(2)) {
        *slot = hex_digit(pair[0])? << 4 | hex_digit(pair[1])?;
    }
    Some(out)
}

fn is_ssl_mode(k: &[u8]) -> bool {
    [&b"ssl-mode"[..], b"ssl_mode", b"sslmode"]
        .into_iter()
        .any(|name| k.eq_ignore_ascii_case(name))
}

fn is_tls_parameter(k: &[u8]) -> bool {
    let starts = |prefix: &[u8]| {
        k.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    starts(b"ssl")
        || starts(b"tls")
        || [&b"require_ssl"[..], b"verify_ca", b"verify_identity"]
            .into_iter()
            .any(|name| k.eq_ignore_ascii_case(name))
}

/// The URL text as `url::Url` read it, in a wiping buffer: trimmed of surrounding whitespace and C0
/// controls, every ASCII tab and newline inside removed.
fn held(text: &str) -> SecureVec {
    let text = text.trim().trim_matches(|c: char| c <= ' ');
    let mut out = SecureVec::zeroed(text.len());
    let mut n = 0;
    let kept = text.bytes().filter(|b| !matches!(b, b'\t' | b'\n' | b'\r'));
    for (slot, b) in out.iter_mut().zip(kept) {
        *slot = b;
        n += 1;
    }
    out.truncate(n);
    out
}

/// The URL's parts, borrowed from the held text (still percent-encoded).
struct Parts<'a> {
    user: &'a str,
    password: &'a str,
    /// The host as `url::Url` wrote it (an IPv6 literal compressed, without its brackets; other bytes
    /// than printable ASCII percent-encoded); `None` when the URL names none.
    host: Option<String>,
    port: Option<u16>,
    /// The path's first segment, its dot segments resolved.
    db: Option<&'a str>,
    query: &'a str,
}

/// Split a URL as WHATWG reads a non-special one: `scheme:[//[user[:password]@]host[:port]]path[?query][#fragment]`.
fn split(text: &str) -> Result<Parts<'_>, OptsError> {
    let withheld = || OptsError(WITHHELD);
    let (scheme, rest) = text.split_once(':').ok_or_else(withheld)?;
    let mut letters = scheme.bytes();
    let is_scheme = letters.next().is_some_and(|b| b.is_ascii_alphabetic())
        && letters.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !is_scheme {
        return Err(withheld());
    }
    if !scheme.eq_ignore_ascii_case("mysql") {
        return Err(OptsError(NOT_MYSQL));
    }
    // The fragment is never read; `#` ends every other part.
    let rest = rest.split_once('#').map_or(rest, |(kept, _)| kept);
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path) = match rest.strip_prefix("//") {
        Some(after) => after.find('/').map_or((after, ""), |at| after.split_at(at)),
        None if rest.starts_with('/') => ("", rest),
        // `mysql:` with no `/` after it cannot be a base.
        None => return Err(withheld()),
    };
    // The LAST `@` ends the userinfo (an earlier one is password text); its first `:` ends the user.
    let (userinfo, hostport) = match authority.rfind('@') {
        Some(at) => (authority.get(..at), authority.get(at + 1..).unwrap_or("")),
        None => (None, authority),
    };
    let (user, password) =
        userinfo.map_or(("", ""), |info| info.split_once(':').unwrap_or((info, "")));
    // The port follows the first `:` outside an IPv6 literal's brackets.
    let mut bracketed = false;
    let end = hostport
        .bytes()
        .position(|b| {
            match b {
                b'[' => bracketed = true,
                b']' => bracketed = false,
                b':' if !bracketed => return true,
                _ => {}
            }
            false
        })
        .unwrap_or(hostport.len());
    let host = hostport.get(..end).unwrap_or("");
    let port = hostport.get(end + 1..);
    if host.is_empty() && (port.is_some() || userinfo.is_some()) {
        return Err(withheld());
    }
    let port = match port {
        None | Some("") => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
            Some(p.parse::<u16>().map_err(|_| withheld())?)
        }
        Some(_) => return Err(withheld()),
    };
    let host = if host.is_empty() {
        None
    } else {
        Some(opaque_host(host)?)
    };
    Ok(Parts {
        user,
        password,
        host,
        port,
        db: first_segment(path),
        query,
    })
}

/// A non-special URL's host: an IPv6 literal, or any text without a forbidden host character,
/// controls and non-ASCII percent-encoded.
fn opaque_host(raw: &str) -> Result<String, OptsError> {
    if let Some(inner) = raw.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or(OptsError(WITHHELD))?;
        let address: std::net::Ipv6Addr = inner.parse().map_err(|_| OptsError(WITHHELD))?;
        return Ok(ipv6_text(address));
    }
    let forbidden = [
        '\0', '\t', '\n', '\r', ' ', '#', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|',
    ];
    if raw.contains(forbidden) {
        return Err(OptsError(WITHHELD));
    }
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if !(0x20..0x7F).contains(&b) {
            let _ = write!(out, "%{b:02X}");
        } else {
            out.push(char::from(b));
        }
    }
    Ok(out)
}

/// An IPv6 address as `url::Url` writes one: lowercase hex pieces, the longest run of two or more
/// zero pieces (the first of equal runs) written `::`.
fn ipv6_text(address: std::net::Ipv6Addr) -> String {
    let pieces = address.segments();
    let (mut start, mut end) = (8, 8);
    let mut at = 0;
    while at < 8 {
        if pieces[at] == 0 {
            let first = at;
            while at < 8 && pieces[at] == 0 {
                at += 1;
            }
            if at - first >= 2 && at - first > end - start {
                (start, end) = (first, at);
            }
        } else {
            at += 1;
        }
    }
    let mut out = String::new();
    let mut at = 0;
    while at < 8 {
        if at == start {
            out.push_str(if at == 0 { "::" } else { ":" });
            at = end;
            if at == 8 {
                break;
            }
        }
        let _ = write!(out, "{:x}", pieces[at]);
        if at < 7 {
            out.push(':');
        }
        at += 1;
    }
    out
}

fn is_dot(segment: &str) -> bool {
    segment == "." || segment.eq_ignore_ascii_case("%2e")
}

fn is_dot_dot(segment: &str) -> bool {
    ["..", ".%2e", "%2e.", "%2e%2e"]
        .into_iter()
        .any(|dots| segment.eq_ignore_ascii_case(dots))
}

/// The first segment of a path that starts with `/`, after `.` and `..` segments are resolved.
fn first_segment(path: &str) -> Option<&str> {
    let rest = path.strip_prefix('/')?;
    // Only the first surviving segment is needed. Depth tells us when a parent
    // segment has removed it and the next ordinary segment becomes the first.
    let mut first = "";
    let mut depth = 0usize;
    for segment in rest.split('/') {
        if is_dot_dot(segment) {
            depth = depth.saturating_sub(1);
        } else if !is_dot(segment) {
            if depth == 0 {
                first = segment;
            }
            depth += 1;
        }
    }
    Some(if depth == 0 { "" } else { first })
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// One query name or value, form-decoded (`+` is a space, `%XX` a byte, a `%` without two hex
/// digits stays) into a wiping buffer: a password written unencoded can reach the query.
fn form_decoded(raw: &str) -> SecureVec {
    let bytes = raw.as_bytes();
    let mut out = SecureVec::zeroed(bytes.len());
    let mut n = 0;
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let (byte, step) = match b {
            b'+' => (b' ', 1),
            b'%' => match (
                bytes.get(at + 1).copied().and_then(hex_digit),
                bytes.get(at + 2).copied().and_then(hex_digit),
            ) {
                (Some(hi), Some(lo)) => (hi << 4 | lo, 3),
                _ => (b'%', 1),
            },
            _ => (b, 1),
        };
        if let Some(slot) = out.get_mut(n) {
            *slot = byte;
            n += 1;
        }
        at += step;
    }
    out.truncate(n);
    out
}

/// The query's `name=value` pairs in order (empty pieces skipped), each decoded into a wiping buffer.
fn query_pairs(query: &str) -> Vec<(SecureVec, SecureVec)> {
    query
        .split('&')
        .filter(|piece| !piece.is_empty())
        .map(|piece| {
            let (name, value) = piece.split_once('=').unwrap_or((piece, ""));
            (form_decoded(name), form_decoded(value))
        })
        .collect()
}

/// A query value kept as text (a user, host, socket path or database name).
fn lossy(value: &[u8]) -> String {
    String::from_utf8_lossy(value).into_owned()
}

/// A query value read as `T`; `None` when it is not UTF-8 or does not read.
fn read<T: std::str::FromStr>(value: &[u8]) -> Option<T> {
    std::str::from_utf8(value).ok()?.parse().ok()
}

impl Opts {
    /// Read the URL. Every refusal is a fixed text; none quotes the URL.
    pub(crate) fn parse(text: &str) -> Result<Opts, OptsError> {
        let held = held(text);
        let text = std::str::from_utf8(&held).map_err(|_| OptsError(WITHHELD))?;
        let parts = split(text)?;
        let has_password = !parts.password.is_empty();
        let bad = |text: &'static str| OptsError(if has_password { WITHHELD } else { text });
        let mut user = Some(parts.user)
            .filter(|u| !u.is_empty())
            .map(|u| decoded_checked(u, bad))
            .transpose()?;
        let password = if has_password {
            decoded_password(parts.password)
        } else {
            SecureVec::new()
        };
        let mut host = parts.host;
        let mut port = parts.port.unwrap_or(3306);
        let mut db_name = parts
            .db
            .filter(|d| !d.is_empty())
            .map(|d| decoded_checked(d, bad))
            .transpose()?;
        let mut socket: Option<String> = None;
        let mut enable_cleartext_plugin = false;
        let mut rsa_pin = None;
        let mut max_allowed_packet = None;
        // `ssl-mode`: `Some(true)` verifying, `Some(false)` DISABLED, `None` not written.
        let mut ssl_mode: Option<bool> = None;
        let pairs = query_pairs(parts.query);
        for (index, (key, value)) in pairs.iter().enumerate() {
            // A repeated parameter takes its last value, as the driver's map of them kept it.
            if pairs.get(index + 1..).is_some_and(|later| {
                later
                    .iter()
                    .any(|(name, _)| name.as_slice() == key.as_slice())
            }) {
                continue;
            }
            match key.as_slice() {
                b"pass" => return Err(OptsError(WITHHELD)),
                b"user" => {
                    let u = lossy(value);
                    if u.contains('\0') {
                        return Err(bad(BAD_VALUE));
                    }
                    user = Some(u);
                }
                b"host" => {
                    let raw = std::str::from_utf8(value).map_err(|_| bad(BAD_VALUE))?;
                    host = Some(opaque_host(raw).map_err(|_| bad(BAD_VALUE))?);
                }
                b"port" => port = read(value).ok_or_else(|| bad(BAD_VALUE))?,
                // An empty path names no socket: refused, never a dial of `unix:` with TLS turned off.
                b"socket" if value.is_empty() => return Err(bad(BAD_VALUE)),
                b"socket" => {
                    let path = std::str::from_utf8(value).map_err(|_| bad(BAD_VALUE))?;
                    if path.chars().any(char::is_control) {
                        return Err(bad(BAD_VALUE));
                    }
                    socket = Some(path.to_owned());
                }
                b"db_name" => {
                    let db = lossy(value);
                    if db.contains('\0') {
                        return Err(bad(BAD_VALUE));
                    }
                    db_name = Some(db);
                }
                b"enable_cleartext_plugin" => {
                    enable_cleartext_plugin = read(value).ok_or_else(|| bad(BAD_VALUE))?;
                }
                b"secure_auth" => {
                    if read::<bool>(value).ok_or_else(|| bad(BAD_VALUE))? {
                        // The default; nothing to apply.
                    } else {
                        return Err(bad(OLD_PASSWORD));
                    }
                }
                b"server_public_key_sha256" => {
                    let pin = std::str::from_utf8(value).ok().and_then(hex32);
                    rsa_pin = Some(pin.ok_or_else(|| bad(BAD_VALUE))?);
                }
                b"max_allowed_packet" => {
                    let n: usize = read(value).ok_or_else(|| bad(BAD_VALUE))?;
                    if !(MAX_PACKET_FLOOR..=MAX_PACKET_CEILING).contains(&n) {
                        return Err(OptsError(PACKET_RANGE));
                    }
                    max_allowed_packet = Some(n);
                }
                b"compress" => return Err(bad(COMPRESSION)),
                b"pool_min"
                | b"pool_max"
                | b"prefer_socket"
                | b"reset_connection"
                | b"check_health"
                | b"tcp_keepalive_time_ms"
                | b"tcp_keepalive_probe_interval_secs"
                | b"tcp_keepalive_probe_count"
                | b"tcp_user_timeout_ms"
                | b"tcp_connect_timeout_ms"
                | b"stmt_cache_size" => return Err(bad(HOST_OWNED)),
                k if is_ssl_mode(k) => {
                    let is = |mode: &str| value.eq_ignore_ascii_case(mode.as_bytes());
                    ssl_mode = Some(
                        if is("REQUIRED") || is("VERIFY_CA") || is("VERIFY_IDENTITY") {
                            true
                        } else if is("DISABLED") {
                            false
                        } else if is("PREFERRED") {
                            return Err(OptsError(PREFERRED_REFUSED));
                        } else {
                            return Err(bad(BAD_VALUE));
                        },
                    );
                }
                k if is_tls_parameter(k) => return Err(bad(TLS_PARAMETER)),
                _ => return Err(bad(UNKNOWN_PARAMETER)),
            }
        }
        // A unix socket carries no TLS (the connector has none on one): plaintext unless a verifying mode was
        // asked for, which is refused rather than silently dropped.
        let tls = match (socket.is_some(), ssl_mode) {
            (true, Some(true)) => return Err(OptsError(TLS_OVER_A_SOCKET)),
            (true, _) => false,
            (false, mode) => mode.unwrap_or(true),
        };
        let (dial, sni) = match (&socket, host) {
            (Some(path), _) => (format!("unix:{path}"), String::new()),
            (None, Some(h)) if !h.is_empty() => {
                let wrapped = if h.contains(':') {
                    format!("[{h}]:{port}")
                } else {
                    format!("{h}:{port}")
                };
                (wrapped, h)
            }
            _ => return Err(OptsError(NO_HOST)),
        };
        if db_name.as_deref().is_none_or(str::is_empty) {
            return Err(OptsError(NO_DATABASE));
        }
        Ok(Opts {
            user,
            password,
            db_name,
            sni,
            tls,
            socket: socket.is_some(),
            enable_cleartext_plugin,
            rsa_pin,
            max_allowed_packet,
            dial,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DES-store-zeroizing-residual T2 (#24): the URL password is held by the SDK `SecureVec`, decoded in
    /// place, never in a `zeroize::Zeroizing` wrapper or a plain `Vec`.
    #[test]
    fn the_password_is_an_sdk_secure_vec() {
        let o = Opts::parse("mysql://user:p%40ss@db.internal:3307/app").unwrap();
        let password: &busbar_plugin_sdk::secure::SecureVec = &o.password;
        assert_eq!(password.as_slice(), b"p@ss");
    }

    #[test]
    fn a_plain_url_reads_its_parts_and_defaults_to_tls() {
        let o = Opts::parse("mysql://user:p%40ss@db.internal:3307/app").unwrap();
        assert_eq!(o.user.as_deref(), Some("user"));
        assert_eq!(o.password.as_slice(), b"p@ss");
        assert_eq!(o.db_name.as_deref(), Some("app"));
        assert_eq!(o.dial, "db.internal:3307");
        assert_eq!(o.sni, "db.internal");
        assert!(o.tls && !o.socket);
    }

    #[test]
    fn ssl_mode_disabled_is_plaintext_and_a_socket_dials_unix() {
        let o = Opts::parse("mysql://u:p@127.0.0.1/db?ssl-mode=DISABLED").unwrap();
        assert!(!o.tls);
        let o = Opts::parse("mysql://u:p@h/db?socket=/run/mysqld.sock").unwrap();
        assert!(!o.tls && o.socket);
        assert_eq!(o.dial, "unix:/run/mysqld.sock");
        let o = Opts::parse("mysql://u:p@[::1]:3306/db").unwrap();
        assert_eq!(o.dial, "[::1]:3306");
    }

    #[test]
    fn preferred_is_refused_with_the_policy_text_and_a_socket_with_tls_is_refused() {
        let e = Opts::parse("mysql://u:p@h/db?ssl-mode=PREFERRED").unwrap_err();
        assert!(e
            .0
            .starts_with("BUSBAR-3142: ssl-mode=PREFERRED is opportunistic"));
        assert!(e.0.contains("insecure_transport: { accept: plaintext"));
        let e = Opts::parse("mysql://u:p@h/db?socket=/s&ssl-mode=REQUIRED").unwrap_err();
        assert!(e.0.contains("TLS is not supported over a unix socket"));
    }

    /// TRANSPORT-SECURITY-POLICY 5 and 8 mysql P arm: the ssl-mode to ENDPOINT table `check` declares. No ssl-mode and
    /// the verifying modes are TLS_INBAND for every host, loopback included; DISABLED is TLS_NONE; `socket=` is a
    /// `unix:` dest with TLS_NONE.
    #[test]
    fn the_ssl_mode_table_states_each_endpoint_mode() {
        use busbar_plugin_sdk::need::need_flag::{TLS_INBAND, TLS_NONE};
        for (url, dial, tls) in [
            ("mysql://u:p@db.internal/d", "db.internal:3306", TLS_INBAND),
            (
                "mysql://u:p@db.internal/d?ssl-mode=REQUIRED",
                "db.internal:3306",
                TLS_INBAND,
            ),
            (
                "mysql://u:p@db.internal/d?ssl-mode=VERIFY_CA",
                "db.internal:3306",
                TLS_INBAND,
            ),
            (
                "mysql://u:p@db.internal/d?ssl_mode=verify_identity",
                "db.internal:3306",
                TLS_INBAND,
            ),
            ("mysql://u:p@127.0.0.1/d", "127.0.0.1:3306", TLS_INBAND),
            (
                "mysql://u:p@db.internal/d?ssl-mode=DISABLED",
                "db.internal:3306",
                TLS_NONE,
            ),
            (
                "mysql://u:p@h/d?socket=/run/mysqld.sock",
                "unix:/run/mysqld.sock",
                TLS_NONE,
            ),
        ] {
            let o = Opts::parse(url).unwrap_or_else(|e| panic!("{url}: {e}"));
            assert_eq!(
                (o.dial.as_str(), crate::door::tls_of(&o)),
                (dial, tls),
                "{url}"
            );
        }
    }

    #[test]
    fn a_refusal_never_quotes_the_url() {
        for url in [
            "mysql://u:hunter2@h/db?bogus=1",
            "mysql://u:hunter2@h/db?port=zz",
            "mysql://u:hunter2@h/db?secure_auth=false",
            "mysql://u:hunter2@h/db?tls_version=1",
            "mysql://u:hunter2@h/db?pool_max=2",
            "mysql://u:hunter2@h/db?pass=hunter2",
            "postgres://u:hunter2@h/db",
        ] {
            let e = Opts::parse(url).unwrap_err().to_string();
            assert!(!e.contains("hunter2") && !e.contains("bogus"), "{url}: {e}");
        }
    }

    /// busbar#463: the hand split reads every part as `url::Url` read it (the parser it replaces, a
    /// dev-dependency only to prove this), and refuses what it refused.
    #[test]
    fn the_split_reads_each_part_as_url_did() {
        for text in [
            "mysql://user:p%40ss@db.internal:3307/app",
            "mysql://u:p@[::1]:3306/db",
            "mysql://u:p@[0:0:0:0:0:0:0:1]/db",
            "mysql://u:p@[2001:db8:0:0:1:0:0:1]/db",
            "mysql://u:p@h/db?ssl-mode=DISABLED&socket=/run/x.sock",
            "MySQL://U:P@H.Example/DB",
            "mysql://u:p:q@h/./db/../app",
            "mysql://u:p@ss@h:0/db",
            "mysql://h",
            "mysql://h/",
            "mysql:///db?socket=/s",
            "mysql:/db?socket=/s",
            "mysql://u@h:00080/%64b?a=1+2&b=%2B&&c&d=&e=%zz",
            "mysql://u:pa ss@h/d b",
            "mysql://u:p\u{e9}@h\u{e9}st/db",
            "mysql://u:p@h/db#frag?x=1",
            "mysql://u:p@h/db?x=1#frag",
            "mysql://u:p@h/%2e%2E/db",
            "  mysql://u:p@h/db\n",
            "mysql://u:p\t@h/db",
        ] {
            let url = url::Url::parse(text.trim()).expect(text);
            let held = held(text);
            let parts = split(std::str::from_utf8(&held).expect(text)).expect(text);
            assert_eq!(decoded(parts.user), decoded(url.username()), "{text}");
            assert_eq!(
                decoded_password(parts.password).as_slice(),
                url.password()
                    .map_or_else(SecureVec::new, decoded_password)
                    .as_slice(),
                "{text}"
            );
            assert_eq!(
                parts.host.as_deref(),
                url.host_str().map(|h| h.trim_matches(['[', ']'])),
                "{text}"
            );
            assert_eq!(parts.port, url.port(), "{text}");
            assert_eq!(
                parts.db.map(decoded),
                url.path_segments().and_then(|mut s| s.next()).map(decoded),
                "{text}"
            );
            let ours: Vec<(Vec<u8>, Vec<u8>)> = query_pairs(parts.query)
                .iter()
                .map(|(k, v)| (k.as_slice().to_vec(), v.as_slice().to_vec()))
                .collect();
            let theirs: Vec<(Vec<u8>, Vec<u8>)> = url
                .query_pairs()
                .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect();
            assert_eq!(ours, theirs, "{text}");
        }
        for refused in [
            "mysql:db",
            "mysql:",
            "nope",
            "1mysql://h/db",
            "mysql://h:99999/db",
            "mysql://h:8x/db",
            "mysql://:3306/db",
            "mysql://u:p@/db",
            "mysql://h^/db",
            "mysql://[::1/db",
            "mysql://[zz]/db",
        ] {
            assert!(
                !url::Url::parse(refused).is_ok_and(|u| !u.cannot_be_a_base()),
                "{refused}"
            );
            assert!(Opts::parse(refused).is_err(), "{refused}");
        }
    }

    /// busbar#463: a password written unencoded that reaches the query is decoded into a wiping
    /// buffer and still refused without being quoted.
    #[test]
    fn a_query_reading_never_quotes_or_keeps_a_password_tail() {
        let e = Opts::parse("mysql://u:hun?ter2@h/db")
            .unwrap_err()
            .to_string();
        assert!(!e.contains("ter2"), "{e}");
        let pairs = query_pairs("a=1+2&b=%2B&&c&d=&e=%zz");
        let first: &(SecureVec, SecureVec) = &pairs[0];
        assert_eq!(
            (first.0.as_slice(), first.1.as_slice()),
            (&b"a"[..], &b"1 2"[..])
        );
        assert_eq!(pairs.len(), 5);
    }

    /// A URL that names no database (no path, an empty path, an empty `db_name=`) is a CONFIG refusal at parse, in
    /// fixed words that quote nothing of it, never a server error at the first statement.
    #[test]
    fn a_url_without_a_database_is_refused_in_fixed_words() {
        for url in [
            "mysql://u@db.internal:3306",
            "mysql://u@db.internal:3306/",
            "mysql://u@db.internal/?ssl-mode=REQUIRED",
            "mysql://u@db.internal/app?db_name=",
            "mysql://u@h/?socket=/run/mysqld.sock",
        ] {
            assert_eq!(
                Opts::parse(url).unwrap_err(),
                OptsError(NO_DATABASE),
                "{url}"
            );
        }
        let e = Opts::parse("mysql://u:hunter2@db.internal:3306")
            .unwrap_err()
            .to_string();
        assert!(!e.contains("hunter2") && !e.contains("db.internal"), "{e}");
        let named = Opts::parse("mysql://u@db.internal/?db_name=app").unwrap();
        assert_eq!(named.db_name.as_deref(), Some("app"));
    }

    #[test]
    fn the_rsa_pin_is_64_hex_digits() {
        let pin = "ab".repeat(32);
        let o = Opts::parse(&format!("mysql://u:p@h/db?server_public_key_sha256={pin}")).unwrap();
        assert_eq!(o.rsa_pin, Some([0xab; 32]));
        assert!(Opts::parse("mysql://u:p@h/db?server_public_key_sha256=zz").is_err());
    }

    #[test]
    fn an_empty_socket_path_is_refused_not_dialled() {
        for url in [
            "mysql://u@db.example.com/app?socket=",
            "mysql://u@h/d?socket=/tmp/m.sock&socket=",
        ] {
            assert_eq!(Opts::parse(url).unwrap_err(), OptsError(BAD_VALUE), "{url}");
        }
        // With a password the refusal is the withheld text, like every other bad value.
        assert_eq!(
            Opts::parse("mysql://u:p@h/d?socket=").unwrap_err(),
            OptsError(WITHHELD)
        );
    }

    #[test]
    fn nul_bytes_and_invalid_host_or_socket_query_values_are_refused() {
        for url in [
            "mysql://alice%00x:pw@127.0.0.1/db",
            "mysql://u:pw@127.0.0.1/app%00x",
            "mysql://u:pw@127.0.0.1/db?host=bad%20host",
            "mysql://u:pw@127.0.0.1/db?socket=/tmp/a%00b.sock",
        ] {
            assert_eq!(Opts::parse(url).unwrap_err(), OptsError(WITHHELD), "{url}");
        }
        for url in [
            "mysql://alice%00x@127.0.0.1/db",
            "mysql://u@127.0.0.1/app%00x",
            "mysql://127.0.0.1/db?host=bad%20host",
            "mysql://127.0.0.1/db?host=a%00b",
            "mysql://127.0.0.1/db?host=%ff",
            "mysql://127.0.0.1/db?socket=/tmp/a%00b.sock",
            "mysql://127.0.0.1/db?socket=/tmp/a%0Ab.sock",
            "mysql://127.0.0.1/db?socket=/tmp/%ff.sock",
            "mysql://127.0.0.1/db?user=a%00b",
            "mysql://127.0.0.1/db?db_name=a%00b",
        ] {
            assert_eq!(Opts::parse(url).unwrap_err(), OptsError(BAD_VALUE), "{url}");
        }
    }

    #[test]
    fn max_allowed_packet_and_auth_and_override_parameters_are_checked() {
        let min = Opts::parse("mysql://u@127.0.0.1/db?max_allowed_packet=1024").unwrap();
        assert_eq!(min.max_allowed_packet, Some(1024));
        let max = Opts::parse("mysql://u@127.0.0.1/db?max_allowed_packet=1073741824").unwrap();
        assert_eq!(max.max_allowed_packet, Some(1 << 30));

        for bad_range in [
            "mysql://u@127.0.0.1/db?max_allowed_packet=0",
            "mysql://u@127.0.0.1/db?max_allowed_packet=1023",
            "mysql://u@127.0.0.1/db?max_allowed_packet=1073741825",
        ] {
            assert_eq!(
                Opts::parse(bad_range).unwrap_err(),
                OptsError(PACKET_RANGE),
                "{bad_range}"
            );
        }
        for bad_num in [
            "mysql://u@127.0.0.1/db?max_allowed_packet=abc",
            "mysql://u@127.0.0.1/db?max_allowed_packet=-1",
        ] {
            assert_eq!(
                Opts::parse(bad_num).unwrap_err(),
                OptsError(BAD_VALUE),
                "{bad_num}"
            );
        }

        let clear = Opts::parse("mysql://u@127.0.0.1/db?enable_cleartext_plugin=true").unwrap();
        assert!(clear.enable_cleartext_plugin);
        let no_clear = Opts::parse("mysql://u@127.0.0.1/db?enable_cleartext_plugin=false").unwrap();
        assert!(!no_clear.enable_cleartext_plugin);
        assert_eq!(
            Opts::parse("mysql://u@127.0.0.1/db?enable_cleartext_plugin=maybe").unwrap_err(),
            OptsError(BAD_VALUE)
        );

        assert!(Opts::parse("mysql://u@127.0.0.1/db?secure_auth=true").is_ok());
        assert_eq!(
            Opts::parse("mysql://u@127.0.0.1/db?secure_auth=false").unwrap_err(),
            OptsError(OLD_PASSWORD)
        );
        assert_eq!(
            Opts::parse("mysql://u@127.0.0.1/db?secure_auth=maybe").unwrap_err(),
            OptsError(BAD_VALUE)
        );

        let over = Opts::parse(
            "mysql://u0:pw@h0:3306/d0?user=u1&host=[2001:db8::1]&port=3307&db_name=d1&port=3308",
        )
        .unwrap();
        assert_eq!(over.user.as_deref(), Some("u1"));
        assert_eq!(over.sni, "2001:db8::1");
        assert_eq!(over.dial, "[2001:db8::1]:3308");
        assert_eq!(over.db_name.as_deref(), Some("d1"));
    }

    #[test]
    fn ipv6_compression_and_c0_control_trimming() {
        let all_zero = Opts::parse("mysql://[::]/db").unwrap();
        assert_eq!(
            (all_zero.sni.as_str(), all_zero.dial.as_str()),
            ("::", "[::]:3306")
        );

        let trailing = Opts::parse("mysql://[2001:db8::]/db").unwrap();
        assert_eq!(
            (trailing.sni.as_str(), trailing.dial.as_str()),
            ("2001:db8::", "[2001:db8::]:3306")
        );

        let longest = Opts::parse("mysql://[2001:0:0:1:0:0:0:1]/db").unwrap();
        assert_eq!(longest.sni, "2001:0:0:1::1");

        let tie = Opts::parse("mysql://[2001:0:0:1:1:0:0:1]/db").unwrap();
        assert_eq!(tie.sni, "2001::1:1:0:0:1");

        let trimmed = Opts::parse("\x00\x01 mysql://u:p\t@h/db \x1f\r\n").unwrap();
        let plain = Opts::parse("mysql://u:p@h/db").unwrap();
        assert_eq!(trimmed.user, plain.user);
        assert_eq!(trimmed.password.as_slice(), plain.password.as_slice());
        assert_eq!(trimmed.dial, plain.dial);
        assert_eq!(trimmed.db_name, plain.db_name);
    }
}
