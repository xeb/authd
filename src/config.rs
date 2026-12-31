use anyhow::Context;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub notify: NotifyConfig,
    #[serde(default)]
    pub client: Vec<ClientConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub port: u16,
    pub public_url: String,
    /// Optional dashboard masthead title. Defaults to `AUTH//<HOST>` derived from `public_url`.
    #[serde(default)]
    pub title: Option<String>,
    /// Optional path to the persisted status store JSON (defaults to `state/status.json`).
    #[serde(default)]
    pub state_path: Option<String>,
    #[serde(default)]
    pub access_team_domain: String,
    #[serde(default)]
    pub access_aud: String,
    /// Every email permitted past the origin's Access-JWT check. This is
    /// defense-in-depth behind the Cloudflare Access policy; both must list an
    /// address for it to reach the dashboard.
    #[serde(default)]
    pub allowed_emails: Vec<String>,
}

impl ServerConfig {
    /// True if `email` is on the allow-list (case-insensitive, as Access emails
    /// are not case-sensitive).
    pub fn email_allowed(&self, email: &str) -> bool {
        self.allowed_emails
            .iter()
            .any(|a| a.eq_ignore_ascii_case(email))
    }

    /// Dashboard masthead title: explicit `[server] title` if set, otherwise
    /// derived from `public_url`'s host (e.g. `https://auth.example.com` -> `AUTH//EXAMPLE.COM`).
    pub fn dashboard_title(&self) -> String {
        if let Some(t) = self.title.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
            return t.to_string();
        }
        if let Ok(u) = url::Url::parse(&self.public_url) {
            if let Some(host) = u.host_str() {
                let trimmed = host.strip_prefix("auth.").filter(|s| !s.is_empty()).unwrap_or(host);
                return format!("AUTH//{}", trimmed.to_uppercase());
            }
        }
        "AUTHD".to_string()
    }

    pub fn resolved_state_path(&self) -> PathBuf {
        self.state_path
            .as_deref()
            .map(expand_tilde)
            .unwrap_or_else(|| PathBuf::from("state/status.json"))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NotifyConfig {
    #[serde(default)]
    pub cmd: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClientConfig {
    pub name: String,
    #[serde(default)]
    pub kind: ClientKind,
    #[serde(default)]
    pub check_cmd: String,
    pub check_interval_mins: u64,
    #[serde(default)]
    pub reauth_hint: String,
    /// Optional `.env` path override for `nest` and `spotify` adapters (supports `~/`).
    #[serde(default)]
    pub env_path: Option<String>,
    /// Optional per-account tokens directory override for `gmail`, `gdoc`, and `gworkspace` (supports `~/`).
    #[serde(default)]
    pub tokens_dir: Option<String>,
    /// Optional Google OAuth client `credentials.json` path override (supports `~/`).
    #[serde(default)]
    pub credentials_path: Option<String>,
    /// Optional CLI `config.toml` path override for `[defaults] account` (supports `~/`).
    #[serde(default)]
    pub cli_config_path: Option<String>,
    /// Optional state directory override for `alexa` (defaults to `~/.alexa`; supports `~/`).
    #[serde(default)]
    pub state_dir: Option<String>,
    /// Optional TPM2 `systemd-creds` directory override for `google-ads` (supports `~/`).
    #[serde(default)]
    pub creds_dir: Option<String>,
    /// Optional OAuth `login_hint` email (used by `google-ads`).
    #[serde(default)]
    pub login_hint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientKind {
    Gmail,
    Gdoc,
    Gworkspace,
    Alexa,
    Nest,
    Spotify,
    #[serde(rename = "google-ads", alias = "googleads")]
    GoogleAds,
    #[default]
    Generic,
}

/// Expand a leading `~/` (or bare `~`) using `$HOME`.
pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        return crate::adapters::home();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return crate::adapters::home().join(rest);
    }
    PathBuf::from(path)
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Config> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: Config = toml::from_str(&raw).context("parsing config.toml")?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_config() {
        let cfg = Config::load(Path::new("config.example.toml")).unwrap();
        assert_eq!(cfg.server.port, 7431);
        assert!(cfg
            .server
            .allowed_emails
            .contains(&"you@example.com".to_string()));
        assert_eq!(cfg.server.dashboard_title(), "AUTH//EXAMPLE.COM");
        assert_eq!(cfg.client.len(), 9);
        assert_eq!(cfg.client[0].kind, ClientKind::Gmail);
        assert_eq!(cfg.client[1].kind, ClientKind::Gdoc);
        assert_eq!(cfg.client[1].name, "gdoc");
        assert_eq!(cfg.client[1].check_cmd, "gdoc status");
        assert_eq!(cfg.client[1].check_interval_mins, 60);
        assert_eq!(cfg.client[2].kind, ClientKind::Gworkspace);
        assert_eq!(cfg.client[2].name, "gworkspace");
        assert_eq!(cfg.client[2].check_cmd, "gworkspace status");
        assert_eq!(cfg.client[2].check_interval_mins, 60);
        assert_eq!(cfg.client[3].kind, ClientKind::Alexa);
        assert_eq!(cfg.client[3].name, "alexa-announce");
        assert_eq!(cfg.client[3].check_interval_mins, 360);
        assert_eq!(cfg.client[4].kind, ClientKind::Alexa);
        assert_eq!(cfg.client[4].name, "alexa-command");
        assert_eq!(cfg.client[4].check_cmd, "alexa token-check");
        assert_eq!(cfg.client[5].kind, ClientKind::Nest);
        assert_eq!(cfg.client[5].name, "nest-sdm");
        assert_eq!(cfg.client[5].check_interval_mins, 360);
        assert_eq!(cfg.client[6].kind, ClientKind::Spotify);
        assert_eq!(cfg.client[6].name, "spotify");
        assert_eq!(cfg.client[6].check_interval_mins, 360);
        assert_eq!(cfg.client[7].kind, ClientKind::GoogleAds);
        assert_eq!(cfg.client[7].name, "google-ads");
        assert_eq!(cfg.client[7].check_interval_mins, 360);
        assert_eq!(cfg.client[8].kind, ClientKind::Generic);
        assert_eq!(cfg.client[8].name, "github-cli");
    }

    #[test]
    fn unknown_kind_defaults_generic_and_minimal_config_parses() {
        let cfg: Config = toml::from_str(
            r#"
            [server]
            port = 7431
            public_url = "http://127.0.0.1:7431"
            [[client]]
            name = "x"
            check_cmd = "true"
            check_interval_mins = 5
            "#,
        )
        .unwrap();
        assert_eq!(cfg.client[0].kind, ClientKind::Generic);
        assert_eq!(cfg.notify.cmd, "");
        assert_eq!(cfg.client[0].reauth_hint, "");
    }

    #[test]
    fn dashboard_title_prefers_explicit_title_else_derives_from_public_url() {
        let mut s = ServerConfig {
            port: 7431,
            public_url: "https://auth.example.com".into(),
            title: None,
            state_path: None,
            access_team_domain: "".into(),
            access_aud: "".into(),
            allowed_emails: vec![],
        };
        assert_eq!(s.dashboard_title(), "AUTH//EXAMPLE.COM");
        s.public_url = "https://tokens.home.arpa".into();
        assert_eq!(s.dashboard_title(), "AUTH//TOKENS.HOME.ARPA");
        s.title = Some("ICE//DECK".into());
        assert_eq!(s.dashboard_title(), "ICE//DECK");
    }

    #[test]
    fn email_allowed_is_case_insensitive_membership() {
        let s = ServerConfig {
            port: 0,
            public_url: "http://localhost".into(),
            title: None,
            state_path: None,
            access_team_domain: "t".into(),
            access_aud: "".into(),
            allowed_emails: vec!["alice@example.com".into(), "Bob@Example.com".into()],
        };
        assert!(s.email_allowed("alice@example.com"));
        assert!(s.email_allowed("ALICE@EXAMPLE.COM"));
        assert!(s.email_allowed("bob@example.com"));
        assert!(!s.email_allowed("stranger@evil.example"));
        assert!(!s.email_allowed(""));
    }

    #[test]
    fn expand_tilde_handles_home_and_absolute_paths() {
        let expanded = expand_tilde("~/foo/bar");
        assert!(expanded.ends_with("foo/bar"));
        assert!(!expanded.to_string_lossy().starts_with('~'));
        assert_eq!(expand_tilde("/etc/authd/config.toml"), PathBuf::from("/etc/authd/config.toml"));
    }
}
