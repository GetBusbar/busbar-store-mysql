// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CONNECTION OPTIONS: the `mysql://user:pass@host:port/db?key=value` URL the operator configures, read once
//! into what a connection needs. Core hands the plugin the resolved URL text (the `url` position is a reference
//! position, `Describe::ref_path`); the password is kept only in a [`SecureVec`] buffer, and no refusal text here
//! quotes any part of the URL (a parameter name can be the tail of an unencoded password).

use std::fmt;

use busbar_plugin_abi::secure::SecureVec;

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
pub(crate) const PREFERRED_REFUSED: &str =
    "BUSBAR-3142: ssl-mode=PREFERRED is opportunistic: it falls back \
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

fn hex32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(value.as_bytes().chunks(2)) {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        *slot = u8::try_from(hi << 4 | lo).ok()?;
    }
    Some(out)
}

fn is_ssl_mode(k: &str) -> bool {
    ["ssl-mode", "ssl_mode", "sslmode"]
        .into_iter()
        .any(|name| k.eq_ignore_ascii_case(name))
}

fn is_tls_parameter(k: &str) -> bool {
    let starts = |prefix: &str| {
        k.as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
    };
    starts("ssl")
        || starts("tls")
        || ["require_ssl", "verify_ca", "verify_identity"]
            .into_iter()
            .any(|name| k.eq_ignore_ascii_case(name))
}

impl Opts {
    /// Read the URL. Every refusal is a fixed text; none quotes the URL.
    pub(crate) fn parse(text: &str) -> Result<Opts, OptsError> {
        let url = url::Url::parse(text.trim()).map_err(|_| OptsError(WITHHELD))?;
        if url.scheme() != "mysql" {
            return Err(OptsError(NOT_MYSQL));
        }
        if url.cannot_be_a_base() {
            return Err(OptsError(WITHHELD));
        }
        let mut user = Some(url.username()).filter(|u| !u.is_empty()).map(decoded);
        let password = url.password().map_or_else(SecureVec::new, decoded_password);
        let has_password = url.password().is_some();
        let mut host = url
            .host_str()
            .map(|h| h.trim_matches(['[', ']']).to_owned());
        let mut port = url.port().unwrap_or(3306);
        let mut db_name = url
            .path_segments()
            .and_then(|mut s| s.next().filter(|d| !d.is_empty()).map(decoded));
        let mut socket: Option<String> = None;
        let mut enable_cleartext_plugin = false;
        let mut rsa_pin = None;
        let mut max_allowed_packet = None;
        // `ssl-mode`: `Some(true)` verifying, `Some(false)` DISABLED, `None` not written.
        let mut ssl_mode: Option<bool> = None;
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        for (index, (key, value)) in pairs.iter().enumerate() {
            // A repeated parameter takes its last value, as the driver's map of them kept it.
            if pairs[index + 1..].iter().any(|(later, _)| later == key) {
                continue;
            }
            let bad = |text: &'static str| OptsError(if has_password { WITHHELD } else { text });
            match key.as_str() {
                "pass" => return Err(OptsError(WITHHELD)),
                "user" => user = Some(value.clone()),
                "host" => host = Some(value.trim_matches(['[', ']']).to_owned()),
                "port" => port = value.parse().map_err(|_| bad(BAD_VALUE))?,
                "socket" => socket = Some(value.clone()),
                "db_name" => db_name = Some(value.clone()),
                "enable_cleartext_plugin" => {
                    enable_cleartext_plugin = value.parse().map_err(|_| bad(BAD_VALUE))?;
                }
                "secure_auth" => {
                    if value.parse::<bool>().map_err(|_| bad(BAD_VALUE))? {
                        // The default; nothing to apply.
                    } else {
                        return Err(bad(OLD_PASSWORD));
                    }
                }
                "server_public_key_sha256" => {
                    rsa_pin = Some(hex32(value).ok_or_else(|| bad(BAD_VALUE))?);
                }
                "max_allowed_packet" => {
                    let n: usize = value.parse().map_err(|_| bad(BAD_VALUE))?;
                    if !(MAX_PACKET_FLOOR..=MAX_PACKET_CEILING).contains(&n) {
                        return Err(OptsError(PACKET_RANGE));
                    }
                    max_allowed_packet = Some(n);
                }
                "compress" => return Err(bad(COMPRESSION)),
                "pool_min"
                | "pool_max"
                | "prefer_socket"
                | "reset_connection"
                | "check_health"
                | "tcp_keepalive_time_ms"
                | "tcp_keepalive_probe_interval_secs"
                | "tcp_keepalive_probe_count"
                | "tcp_user_timeout_ms"
                | "tcp_connect_timeout_ms"
                | "stmt_cache_size" => return Err(bad(HOST_OWNED)),
                k if is_ssl_mode(k) => {
                    ssl_mode = Some(match value.to_ascii_uppercase().as_str() {
                        "REQUIRED" | "VERIFY_CA" | "VERIFY_IDENTITY" => true,
                        "DISABLED" => false,
                        "PREFERRED" => return Err(OptsError(PREFERRED_REFUSED)),
                        _ => return Err(bad(BAD_VALUE)),
                    });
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
        let password: &busbar_plugin_abi::secure::SecureVec = &o.password;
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
        use busbar_plugin_abi::need::need_flag::{TLS_INBAND, TLS_NONE};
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

    /// DES-store-zeroizing-residual T4(a), F-1 (busbar#463): the URL password leaves no copy in
    /// memory once the settled bag and the options read from it drop. It covers the bag's JSON
    /// reading (a plain bag, and an escaped 1.5.5 one, whose canonical bag is written too) and the
    /// URL's parsing. The bag is built in a wiping buffer around the canary text, so the test holds
    /// no copy of its own.
    #[test]
    fn the_url_password_leaves_no_copy_after_settle_and_parse() {
        use busbar_plugin_test::canary_scan::WipeProof;
        let bags: [(&[u8], &[u8]); 2] = [
            (
                br#"{"url":"mysql://u:"#,
                br#"@db.internal:3307/app?ssl-mode=REQUIRED","input_budget":4096}"#,
            ),
            (
                br#"{"pool_size":8,"url":"mysql:\/\/u:"#,
                br#"@db.internal:3307\/app","license_key":"x"}"#,
            ),
        ];
        for (head, tail) in bags {
            let proof = WipeProof::text();
            {
                let password = proof.text_payload();
                let mut bag = SecureVec::new();
                bag.extend_from_slice(head);
                bag.extend_from_slice(password.as_bytes());
                bag.extend_from_slice(tail);
                let length = password.len();
                drop(password);
                let settled = crate::settings::settle(&bag).expect("the bag settles");
                let text = std::str::from_utf8(&settled.url).expect("the URL is UTF-8");
                let o = Opts::parse(text).expect("the URL parses");
                assert_eq!(o.password.len(), length);
                assert_eq!(o.dial, "db.internal:3307");
            }
            proof.assert_absent("mysql settings URL password");
        }
    }

    #[test]
    fn the_rsa_pin_is_64_hex_digits() {
        let pin = "ab".repeat(32);
        let o = Opts::parse(&format!("mysql://u:p@h/db?server_public_key_sha256={pin}")).unwrap();
        assert_eq!(o.rsa_pin, Some([0xab; 32]));
        assert!(Opts::parse("mysql://u:p@h/db?server_public_key_sha256=zz").is_err());
    }
}
