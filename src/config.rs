use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::Deserialize;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/scrip/scrip.toml";

/// `base_url` when the config sets none. On a user's machine it names that
/// machine, so the client does not get it as its default server.
pub(crate) const DEFAULT_BASE_URL: &str = "http://localhost:8080";

/// Detail logged for stored pastes: "full" includes the stored id, size and
/// author IP, "url" omits the IP, and "off" records only size. Logs can
/// outlive paste expiry and takedown. Defaults to "url", or "off" with
/// `encrypt_at_rest` to avoid linking stored ids to request metadata. An
/// explicit setting overrides the default; see `Config::log_mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogPastes {
    Url,
    Full,
    Off,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub listen_tcp: Vec<SocketAddr>,
    pub listen_http: Vec<SocketAddr>,
    pub public_tcp_port: Option<u16>,
    pub base_url: String,
    pub db_path: PathBuf,
    /// Networks, in CIDR form, whose X-Forwarded-For is believed, and whose
    /// PROXY protocol header is with `tcp_proxy_protocol`. See
    /// `trusted_nets`.
    pub trusted_proxies: Vec<String>,
    /// Whether a TCP connection from a peer in `trusted_proxies` must start
    /// with a PROXY protocol header, whose address then counts as the source.
    pub tcp_proxy_protocol: bool,
    pub max_paste_bytes: u64,
    /// The most upload bytes that all connections on both doors may hold in
    /// memory at once. An upload that would go past it gets a busy reply.
    pub max_inflight_bytes: u64,
    pub idle_timeout_secs: u64,
    pub total_deadline_secs: u64,
    pub tcp_delete_hint: bool,
    pub retention_days: u64,
    pub quota_bytes: u64,
    pub rate_per_minute: f64,
    pub rate_burst: f64,
    pub read_rate_per_min: f64,
    pub read_burst: f64,
    pub max_conns: usize,
    pub max_conns_per_source: usize,
    pub ban_reload_secs: u64,
    pub gc_interval_secs: u64,
    pub autoban_threshold: u32,
    pub autoban_window_secs: u64,
    pub autoban_minutes: u64,
    pub autoban_factor: f64,
    pub autoban_max_minutes: u64,
    pub autoban_forget_days: u64,
    pub max_pastes_per_source: u32,
    /// None = not set in the file; `log_mode()` picks the real default.
    pub log_pastes: Option<LogPastes>,
    pub encrypt_at_rest: bool,
    /// Shown on the landing page for takedowns and abuse. Unset hides the
    /// contact line entirely rather than printing an empty link.
    pub contact_email: Option<String>,
    /// The paste form on the landing page and its route, `POST /form`. Off,
    /// the page has no form and the route answers like an unknown path.
    pub web_form: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            listen_tcp: vec![
                "[::]:9999".parse().unwrap(),
                "0.0.0.0:9999".parse().unwrap(),
            ],
            listen_http: vec!["127.0.0.1:8080".parse().unwrap()],
            public_tcp_port: None,
            base_url: DEFAULT_BASE_URL.into(),
            db_path: "scrip.db".into(),
            trusted_proxies: vec!["127.0.0.0/8".into(), "::1/128".into()],
            tcp_proxy_protocol: false,
            max_paste_bytes: 512 * 1024,
            max_inflight_bytes: 256 * 1024 * 1024,
            idle_timeout_secs: 5,
            total_deadline_secs: 30,
            tcp_delete_hint: false,
            retention_days: 30,
            quota_bytes: 1024 * 1024 * 1024,
            rate_per_minute: 6.0,
            rate_burst: 5.0,
            read_rate_per_min: 120.0,
            read_burst: 60.0,
            max_conns: 1024,
            // Shared by TCP and HTTP. Allow room for a viewer page and its
            // subresources, including browsers with six connections per host.
            // Twelve also exceeds the kernel's ten-connection intake cap.
            max_conns_per_source: 12,
            ban_reload_secs: 10,
            gc_interval_secs: 3600,
            autoban_threshold: 20,
            autoban_window_secs: 60,
            autoban_minutes: 30,
            autoban_factor: 2.0,
            autoban_max_minutes: 1440,
            autoban_forget_days: 7,
            max_pastes_per_source: 100,
            log_pastes: None,
            encrypt_at_rest: false,
            contact_email: None,
            web_form: false,
        }
    }
}

/// Matches `^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$`.
pub(crate) fn base_url_is_shell_safe(s: &str) -> bool {
    let Some(mut rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    else {
        return false;
    };
    let host_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        .count();
    if host_len == 0 {
        return false;
    }
    rest = &rest[host_len..];
    if let Some(after) = rest.strip_prefix(':') {
        let port_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
        if port_len == 0 {
            return false;
        }
        rest = &after[port_len..];
    }
    match rest.strip_prefix('/') {
        Some(path) => path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'-')),
        None => rest.is_empty(),
    }
}

impl Config {
    /// The effective log shape: an explicit `log_pastes` wins; otherwise
    /// "url", or "off" under encryption at rest.
    pub fn log_mode(&self) -> LogPastes {
        self.log_pastes.unwrap_or(if self.encrypt_at_rest {
            LogPastes::Off
        } else {
            LogPastes::Url
        })
    }

    /// `trusted_proxies` as networks. An IPv4-mapped entry comes back in its
    /// IPv4 form, because `client_ip` compares canonical addresses. A /0 is
    /// refused, in either form: with it, every client could name its own
    /// address.
    pub fn trusted_nets(&self) -> Result<Vec<IpNet>, String> {
        self.trusted_proxies
            .iter()
            .map(|s| {
                let net = s.trim().parse::<IpNet>().map_err(|_| {
                    format!(
                        "trusted_proxies: {s:?} is not a network in CIDR form \
                         (for one address, write 192.0.2.7/32 or 2001:db8::7/128)"
                    )
                })?;
                let net = crate::policy::unmapped(net);
                if net.prefix_len() == 0 {
                    return Err(format!(
                        "trusted_proxies: {s:?} covers every address, so any client \
                         could name its own; list only the proxies you run"
                    ));
                }
                Ok(net)
            })
            .collect()
    }

    /// Trusted networks wider than /8 for IPv4 or /32 for IPv6, for the
    /// startup warning. Empty when the list does not parse.
    pub fn wide_trusted_proxies(&self) -> Vec<IpNet> {
        let mut nets = self.trusted_nets().unwrap_or_default();
        nets.retain(|n| match n {
            IpNet::V4(n) => n.prefix_len() < 8,
            IpNet::V6(n) => n.prefix_len() < 32,
        });
        nets
    }

    /// Explicit path must exist. With no explicit path, the system config is
    /// used when present, else pure defaults.
    pub fn load(explicit: Option<&Path>) -> Result<Config, String> {
        let path = match explicit {
            Some(p) => Some(p.to_path_buf()),
            None => {
                let d = Path::new(DEFAULT_CONFIG_PATH);
                d.exists().then(|| d.to_path_buf())
            }
        };
        match path {
            None => Ok(Config::default()),
            Some(p) => {
                let text = std::fs::read_to_string(&p)
                    .map_err(|e| format!("read config {}: {e}", p.display()))?;
                toml::from_str(&text).map_err(|e| format!("parse config {}: {e}", p.display()))
            }
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.listen_tcp.is_empty() {
            return Err("listen_tcp must not be empty".into());
        }
        if self.public_tcp_port == Some(0) {
            return Err("public_tcp_port must be at least 1".into());
        }
        let scheme_len = if self.base_url.starts_with("http://") {
            Some(7)
        } else if self.base_url.starts_with("https://") {
            Some(8)
        } else {
            None
        };
        match scheme_len {
            None => return Err("base_url must start with http:// or https://".into()),
            Some(n) if self.base_url[n..].is_empty() || self.base_url[n..].starts_with('/') => {
                return Err("base_url must have a host after the scheme".into())
            }
            Some(_) if self.base_url.ends_with('/') => {
                return Err("base_url must not end with a trailing slash".into())
            }
            Some(_) if self.base_url.contains(['"', '<', '>']) => {
                return Err("base_url contains invalid characters".into())
            }
            Some(_) => {}
        }
        if self.tcp_delete_hint && !base_url_is_shell_safe(&self.base_url) {
            return Err(
                "tcp_delete_hint requires base_url to be shell-safe: the host takes \
                 letters, digits, '.' and '-', the optional port takes digits, and \
                 the path takes letters, digits, '.', '-', '_', '~' and '/'"
                    .into(),
            );
        }
        self.trusted_nets()?;
        if self.max_paste_bytes == 0 {
            return Err("max_paste_bytes must be at least 1".into());
        }
        let one_upload = self
            .max_paste_bytes
            .saturating_add(crate::http::ENVELOPE_ALLOWANCE as u64);
        if self.max_inflight_bytes < one_upload {
            return Err(format!(
                "max_inflight_bytes must be at least max_paste_bytes + {} ({one_upload}), \
                 so that one upload at the size cap fits",
                crate::http::ENVELOPE_ALLOWANCE
            ));
        }
        let one_form_post = crate::http::form_request_limit(self) as u64;
        if self.web_form && self.max_inflight_bytes < one_form_post {
            return Err(format!(
                "max_inflight_bytes must be at least 3 * max_paste_bytes + {} ({one_form_post}) \
                 with web_form on, so that one form post at the size cap fits",
                crate::http::ENVELOPE_ALLOWANCE
            ));
        }
        if self.quota_bytes < self.max_paste_bytes {
            return Err("quota_bytes must be at least max_paste_bytes".into());
        }
        if self.idle_timeout_secs == 0 || self.total_deadline_secs < self.idle_timeout_secs {
            return Err("total_deadline_secs must be >= idle_timeout_secs >= 1".into());
        }
        if self.rate_burst < 1.0 || self.rate_per_minute <= 0.0 {
            return Err("rate_burst must be >= 1 and rate_per_minute > 0".into());
        }
        if self.read_burst < 1.0 || self.read_rate_per_min <= 0.0 {
            return Err("read_burst must be >= 1 and read_rate_per_min > 0".into());
        }
        if self.max_conns == 0 || self.max_conns_per_source == 0 {
            return Err("connection caps must be >= 1".into());
        }
        if self.max_conns > 65536 {
            return Err("max_conns must be <= 65536".into());
        }
        if self.retention_days == 0 || self.retention_days > 36500 {
            return Err("retention_days must be between 1 and 36500".into());
        }
        if self.ban_reload_secs == 0 {
            return Err("ban_reload_secs must be >= 1".into());
        }
        if self.gc_interval_secs == 0 {
            return Err("gc_interval_secs must be >= 1".into());
        }
        if self.autoban_threshold == 0 {
            return Err("autoban_threshold must be >= 1".into());
        }
        if self.autoban_window_secs == 0 {
            return Err("autoban_window_secs must be >= 1".into());
        }
        if self.autoban_factor < 1.0 {
            return Err("autoban_factor must be >= 1.0".into());
        }
        if self.autoban_minutes > 0 && self.autoban_max_minutes < self.autoban_minutes {
            return Err("autoban_max_minutes must be >= autoban_minutes".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let c = Config::default();
        assert_eq!(c.base_url, "http://localhost:8080");
        assert_eq!(c.max_paste_bytes, 512 * 1024);
        assert_eq!(c.max_inflight_bytes, 268_435_456);
        assert_eq!(c.read_rate_per_min, 120.0);
        assert_eq!(c.read_burst, 60.0);
        assert_eq!(c.idle_timeout_secs, 5);
        assert_eq!(c.total_deadline_secs, 30);
        assert!(!c.tcp_delete_hint);
        assert_eq!(c.public_tcp_port, None);
        assert!(!c.listen_tcp.is_empty());
        assert!(c.validate().is_ok());
    }

    #[test]
    fn tcp_delete_hint_defaults_off_and_guards_shell_safe_base_url() {
        assert!(!Config::default().tcp_delete_hint);
        let c = Config {
            tcp_delete_hint: true,
            ..Config::default()
        };
        assert!(c.validate().is_ok());
        for good in [
            "https://paste.example",
            "https://paste.example:8443/p/a_b~c.d-e",
        ] {
            let c = Config {
                tcp_delete_hint: true,
                base_url: good.into(),
                ..Config::default()
            };
            assert!(c.validate().is_ok(), "{good}");
        }
        for bad in [
            "https://paste.example/a b",
            "https://paste.example/a'b",
            "https://paste.example/a$b",
            "https://paste.example/a`b",
            "https://paste.example'x",
            "https://paste example",
            "https://pa$te.example",
            "https://paste.example:8'0",
            "https://paste.example:80'",
            "https://paste.example:",
            "https://paste.example?x",
        ] {
            let c = Config {
                tcp_delete_hint: true,
                base_url: bad.into(),
                ..Config::default()
            };
            let err = c.validate().unwrap_err();
            assert!(
                err.contains("tcp_delete_hint") && err.contains("base_url"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn public_tcp_port_parses_and_refuses_zero() {
        let c: Config = toml::from_str("public_tcp_port = 443\n").unwrap();
        assert_eq!(c.public_tcp_port, Some(443));
        assert!(c.validate().is_ok());

        let c: Config = toml::from_str("public_tcp_port = 0\n").unwrap();
        assert_eq!(c.public_tcp_port, Some(0));
        assert!(c.validate().is_err(), "public_tcp_port = 0 must be refused");
    }

    #[test]
    fn no_path_and_no_system_file_yields_defaults() {
        // Explicit None + nonexistent default path = defaults. We cannot control
        // /etc in tests, so this asserts only that load(None) succeeds.
        assert!(Config::load(None).is_ok());
    }

    #[test]
    fn file_values_override_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("scrip.toml");
        std::fs::write(
            &p,
            "base_url = \"https://paste.example.com\"\nmax_paste_bytes = 1024\n",
        )
        .unwrap();
        let c = Config::load(Some(&p)).unwrap();
        assert_eq!(c.base_url, "https://paste.example.com");
        assert_eq!(c.max_paste_bytes, 1024);
        assert_eq!(c.idle_timeout_secs, 5); // untouched key keeps its default
    }

    #[test]
    fn explicit_missing_file_is_an_error() {
        assert!(Config::load(Some(std::path::Path::new("/nonexistent/scrip.toml"))).is_err());
    }

    #[test]
    fn unknown_key_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("scrip.toml");
        std::fs::write(&p, "no_such_key = 1\n").unwrap();
        assert!(Config::load(Some(&p)).is_err());
    }

    #[test]
    fn log_pastes_parses_all_three_and_defaults_to_url() {
        assert_eq!(Config::default().log_mode(), LogPastes::Url);
        for (text, want) in [
            ("log_pastes = \"url\"\n", LogPastes::Url),
            ("log_pastes = \"full\"\n", LogPastes::Full),
            ("log_pastes = \"off\"\n", LogPastes::Off),
        ] {
            let c: Config = toml::from_str(text).unwrap();
            assert_eq!(c.log_mode(), want, "{text}");
        }
        assert!(toml::from_str::<Config>("log_pastes = \"loud\"\n").is_err());
    }

    #[test]
    fn encryption_flips_the_unset_log_default_but_never_an_explicit_choice() {
        let c: Config = toml::from_str("encrypt_at_rest = true\n").unwrap();
        assert_eq!(c.log_mode(), LogPastes::Off);
        let c: Config = toml::from_str("encrypt_at_rest = true\nlog_pastes = \"url\"\n").unwrap();
        assert_eq!(c.log_mode(), LogPastes::Url);
        let c: Config = toml::from_str("log_pastes = \"off\"\n").unwrap();
        assert_eq!(c.log_mode(), LogPastes::Off);
    }

    #[test]
    fn inflight_budget_must_hold_one_upload_at_the_cap() {
        let envelope = crate::http::ENVELOPE_ALLOWANCE as u64;
        let cap = Config::default().max_paste_bytes;
        let with = |max_paste_bytes, max_inflight_bytes| Config {
            max_paste_bytes,
            max_inflight_bytes,
            ..Config::default()
        };
        let err = with(cap, cap + envelope - 1).validate().unwrap_err();
        assert!(err.contains("max_inflight_bytes"), "{err}");
        assert!(err.contains("one upload at the size cap"), "{err}");
        assert!(with(cap, cap + envelope).validate().is_ok());
        assert!(with(100, 100 + envelope - 1).validate().is_err());
        assert!(with(100, 100 + envelope).validate().is_ok());
    }

    #[test]
    fn web_form_is_off_unless_set() {
        assert!(!Config::default().web_form);
        let c: Config = toml::from_str("db_path = \"x.db\"\n").unwrap();
        assert!(!c.web_form);
        let c: Config = toml::from_str("web_form = true\n").unwrap();
        assert!(c.web_form);
        assert!(c.validate().is_ok());
        assert!(toml::from_str::<Config>("web_form = \"yes\"\n").is_err());
    }

    #[test]
    fn with_the_form_on_the_budget_must_hold_one_form_post_at_the_cap() {
        let envelope = crate::http::ENVELOPE_ALLOWANCE as u64;
        let cap = Config::default().max_paste_bytes;
        let with = |web_form, max_paste_bytes: u64, max_inflight_bytes| Config {
            web_form,
            max_paste_bytes,
            max_inflight_bytes,
            ..Config::default()
        };
        let one_form_post = 3 * cap + envelope;
        let err = with(true, cap, one_form_post - 1).validate().unwrap_err();
        assert!(err.contains("max_inflight_bytes"), "{err}");
        assert!(err.contains("with web_form on"), "{err}");
        assert!(err.contains("one form post at the size cap"), "{err}");
        assert!(with(true, cap, one_form_post).validate().is_ok());
        // Off, one upload at the cap is still enough.
        assert!(with(false, cap, cap + envelope).validate().is_ok());
        assert!(with(true, 100, 300 + envelope - 1).validate().is_err());
        assert!(with(true, 100, 300 + envelope).validate().is_ok());
    }

    #[test]
    fn validate_rejects_nonsense() {
        let mut c = Config::default();
        c.listen_tcp.clear();
        assert!(c.validate().is_err());

        let c = Config {
            max_paste_bytes: 0,
            ..Config::default()
        };
        assert!(c.validate().is_err());

        let c = Config {
            total_deadline_secs: 1, // below idle timeout
            ..Config::default()
        };
        assert!(c.validate().is_err());

        let c = Config {
            base_url: String::new(),
            ..Config::default()
        };
        assert!(c.validate().is_err());

        let c = Config {
            base_url: "ftp://x".into(),
            ..Config::default()
        };
        assert!(c.validate().is_err());

        let c = Config {
            base_url: "https://x/".into(),
            ..Config::default()
        };
        assert!(c.validate().is_err(), "trailing slash must be rejected");

        let c = Config {
            base_url: "https:///x".into(),
            ..Config::default()
        };
        assert!(
            c.validate().is_err(),
            "authority-less base_url must be rejected"
        );

        let c = Config {
            base_url: "https://x/\"><script>".into(),
            ..Config::default()
        };
        assert!(
            c.validate().is_err(),
            "html-breaking chars in base_url must be rejected"
        );

        let c = Config {
            base_url: "http://".into(),
            ..Config::default()
        };
        assert!(c.validate().is_err(), "bare scheme must be rejected");

        let mut c = Config::default();
        c.quota_bytes = c.max_paste_bytes - 1; // quota smaller than one paste
        assert!(c.validate().is_err());

        let c = Config {
            gc_interval_secs: 0,
            ..Config::default()
        };
        assert!(c.validate().is_err());

        let c = Config {
            read_burst: 0.5,
            ..Config::default()
        };
        assert!(c.validate().is_err(), "read_burst below 1 must be rejected");

        let c = Config {
            read_rate_per_min: 0.0,
            ..Config::default()
        };
        assert!(
            c.validate().is_err(),
            "read_rate_per_min 0 must be rejected"
        );

        let c = Config {
            autoban_threshold: 0,
            ..Config::default()
        };
        assert!(
            c.validate().is_err(),
            "autoban_threshold 0 must be rejected"
        );

        let c = Config {
            autoban_window_secs: 0,
            ..Config::default()
        };
        assert!(
            c.validate().is_err(),
            "autoban_window_secs 0 must be rejected"
        );

        let c = Config {
            autoban_factor: 0.5,
            ..Config::default()
        };
        assert!(
            c.validate().is_err(),
            "autoban_factor below 1.0 must be rejected"
        );

        let c = Config {
            autoban_minutes: 30,
            autoban_max_minutes: 29,
            ..Config::default()
        };
        assert!(
            c.validate().is_err(),
            "autoban_max_minutes below autoban_minutes must be rejected when autoban is enabled"
        );
    }

    fn nets(v: &[&str]) -> Vec<IpNet> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn trusted_proxies_default_is_loopback() {
        let c = Config::default();
        assert_eq!(c.trusted_proxies, ["127.0.0.0/8", "::1/128"]);
        assert_eq!(c.trusted_nets().unwrap(), nets(&["127.0.0.0/8", "::1/128"]));
        // a file that does not name the key keeps the default
        let c: Config = toml::from_str("db_path = \"x.db\"\n").unwrap();
        assert_eq!(c.trusted_proxies, ["127.0.0.0/8", "::1/128"]);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn trusted_proxies_takes_v4_and_v6_networks() {
        let c: Config = toml::from_str(
            "trusted_proxies = [\"10.88.0.0/16\", \"2001:db8::/48\", \"192.0.2.7/32\", \
             \"::ffff:198.51.100.0/120\"]\n",
        )
        .unwrap();
        assert!(c.validate().is_ok());
        // the mapped entry comes back as the v4 net it stands for
        assert_eq!(
            c.trusted_nets().unwrap(),
            nets(&[
                "10.88.0.0/16",
                "2001:db8::/48",
                "192.0.2.7/32",
                "198.51.100.0/24"
            ])
        );
    }

    #[test]
    fn trusted_proxies_refuses_what_does_not_parse() {
        for bad in ["10.0.0.1", "10.0.0.0/33", "proxy.local/32", "", "::1/129"] {
            let c = Config {
                trusted_proxies: vec!["127.0.0.0/8".into(), bad.into()],
                ..Config::default()
            };
            let err = c.validate().unwrap_err();
            assert!(
                err.contains("trusted_proxies") && err.contains("CIDR"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn trusted_proxies_refuses_every_slash_zero() {
        for all in ["0.0.0.0/0", "::/0", "10.0.0.0/0", "::ffff:0.0.0.0/96"] {
            let c = Config {
                trusted_proxies: vec![all.into()],
                ..Config::default()
            };
            let err = c.validate().unwrap_err();
            assert!(err.contains("covers every address"), "{all}: {err}");
        }
        // also when it comes from a file, as at startup
        let c: Config = toml::from_str("trusted_proxies = [\"::/0\"]\n").unwrap();
        assert!(c.validate().is_err());
    }

    #[test]
    fn wide_trusted_proxies_are_picked_out_for_the_warning() {
        assert!(Config::default().wide_trusted_proxies().is_empty());
        let c = Config {
            trusted_proxies: vec![
                "10.0.0.0/8".into(),
                "10.0.0.0/7".into(),
                "2001:db8::/32".into(),
                "2001:db8::/31".into(),
                "::ffff:10.0.0.0/103".into(),
            ],
            ..Config::default()
        };
        assert_eq!(
            c.wide_trusted_proxies(),
            nets(&["10.0.0.0/7", "2001:db8::/31", "10.0.0.0/7"])
        );
    }

    #[test]
    fn tcp_proxy_protocol_is_off_unless_set() {
        assert!(!Config::default().tcp_proxy_protocol);
        let c: Config = toml::from_str("db_path = \"x.db\"\n").unwrap();
        assert!(!c.tcp_proxy_protocol);
        let c: Config = toml::from_str("tcp_proxy_protocol = true\n").unwrap();
        assert!(c.tcp_proxy_protocol);
        assert!(c.validate().is_ok());
        assert!(toml::from_str::<Config>("tcp_proxy_protocol = \"yes\"\n").is_err());
    }

    #[test]
    fn trusted_proxies_may_be_empty() {
        let c: Config = toml::from_str("trusted_proxies = []\n").unwrap();
        assert!(c.validate().is_ok());
        assert!(c.trusted_nets().unwrap().is_empty());
    }
}
