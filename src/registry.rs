use crate::config::{expand_tilde, ClientConfig, ClientKind, Config};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Longest legal email address per RFC 5321.
const MAX_ACCOUNT_LEN: usize = 254;

/// True when `s` is safe to use both as a single-quoted `sh -c` argument and as
/// a filename component. Deliberately stricter than RFC 5322: authd only ever
/// handles ordinary mailbox addresses, and anything exotic is not worth the
/// injection surface.
pub fn is_valid_account(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_ACCOUNT_LEN {
        return false;
    }
    if s.chars().filter(|c| *c == '@').count() != 1 {
        return false;
    }
    if s.contains("..") {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '-' | '_' | '+'))
}

/// Wrap in single quotes for `sh -c`. Only ever called on values that already
/// passed `is_valid_account`, which rejects quotes outright.
pub fn shell_quote(s: &str) -> String {
    format!("'{s}'")
}

/// Account names discovered from a multi-account tokens directory: every
/// `<email>.json` whose stem is a valid account, sorted for stable ordering.
pub fn discover_accounts_in(dir: &Path) -> Vec<String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut out: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let path = e.path();
            if path.extension()?.to_str()? != "json" {
                return None;
            }
            let stem = path.file_stem()?.to_str()?.to_string();
            if is_valid_account(&stem) {
                Some(stem)
            } else {
                eprintln!("authd: ignoring token file with unusable account name: {stem:?}");
                None
            }
        })
        .collect();
    out.sort();
    out
}

/// `[defaults] account` from a multi-account CLI's `config.toml`.
pub fn default_account_from(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let val: toml::Value = toml::from_str(&raw).ok()?;
    let acct = val.get("defaults")?.get("account")?.as_str()?.to_string();
    is_valid_account(&acct).then_some(acct)
}

/// Write `[defaults] account = "<account>"` into a CLI's `config.toml`,
/// preserving all other existing tables and keys. Creates parent directories
/// and the file if missing, and swaps it atomically via a unique temp file.
pub fn set_default_account_in(path: &Path, account: &str) -> anyhow::Result<()> {
    use anyhow::Context;

    anyhow::ensure!(is_valid_account(account), "invalid account name");

    let mut root: toml::Table = match std::fs::read_to_string(path) {
        Ok(raw) => toml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => toml::Table::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };

    match root.entry("defaults") {
        toml::map::Entry::Occupied(mut occ) => {
            let tbl = occ
                .get_mut()
                .as_table_mut()
                .with_context(|| format!("[defaults] in {} is not a table", path.display()))?;
            tbl.insert("account".into(), toml::Value::String(account.to_string()));
        }
        toml::map::Entry::Vacant(vac) => {
            let mut tbl = toml::Table::new();
            tbl.insert("account".into(), toml::Value::String(account.to_string()));
            vac.insert(toml::Value::Table(tbl));
        }
    }

    let rendered = toml::to_string_pretty(&root).context("serializing config.toml")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(format!(".{}.{:x}.tmp", std::process::id(), rand::random::<u32>()));
    let tmp_path = PathBuf::from(tmp_name);
    if let Err(e) = std::fs::write(&tmp_path, rendered.as_bytes()) {
        std::fs::remove_file(&tmp_path).ok();
        return Err(e).with_context(|| format!("writing {}", tmp_path.display()));
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        std::fs::remove_file(&tmp_path).ok();
        return Err(e).with_context(|| {
            format!("renaming {} to {}", tmp_path.display(), path.display())
        });
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Target {
    pub key: String,
    pub client: String,
    pub account: Option<String>,
    pub kind: ClientKind,
    pub check_cmd: String,
    pub check_interval_mins: u64,
    pub reauth_hint: String,
    pub is_default: bool,
    pub tokens_dir: Option<PathBuf>,
    pub credentials_path: Option<PathBuf>,
    pub cli_config_path: Option<PathBuf>,
    pub env_path: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub creds_dir: Option<PathBuf>,
    pub login_hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ClientGroup {
    pub name: String,
    pub kind: ClientKind,
    pub supports_add: bool,
    pub supports_default: bool,
    pub default_account: Option<String>,
    pub warning: Option<String>,
    pub targets: Vec<Target>,
}

pub fn target_key(client: &str, account: Option<&str>) -> String {
    match account {
        Some(a) => format!("{client}:{a}"),
        None => client.to_string(),
    }
}

pub fn tokens_dir_for(kind: ClientKind) -> Option<PathBuf> {
    match kind {
        ClientKind::Gmail => Some(crate::adapters::home().join(".gmail-cli/tokens")),
        ClientKind::Gdoc => Some(crate::adapters::home().join(".gdoc/tokens")),
        ClientKind::Gworkspace => Some(crate::adapters::home().join(".gworkspace/tokens")),
        _ => None,
    }
}

pub fn tokens_dir_for_client(c: &ClientConfig) -> Option<PathBuf> {
    if let Some(p) = &c.tokens_dir {
        return Some(expand_tilde(p));
    }
    tokens_dir_for(c.kind)
}

pub fn credentials_path_for(kind: ClientKind) -> PathBuf {
    match kind {
        ClientKind::Gdoc => {
            let primary = crate::adapters::home().join(".gdoc/credentials.json");
            if primary.exists() {
                primary
            } else {
                crate::adapters::home().join(".gmail-cli/credentials.json")
            }
        }
        ClientKind::Gworkspace => {
            let primary = crate::adapters::home().join(".gworkspace/credentials.json");
            if primary.exists() {
                primary
            } else {
                crate::adapters::home().join(".gmail-cli/credentials.json")
            }
        }
        _ => crate::adapters::home().join(".gmail-cli/credentials.json"),
    }
}

pub fn credentials_path_for_client(c: &ClientConfig) -> PathBuf {
    if let Some(p) = &c.credentials_path {
        return expand_tilde(p);
    }
    credentials_path_for(c.kind)
}

pub fn cli_config_path_for(kind: ClientKind) -> Option<PathBuf> {
    match kind {
        ClientKind::Gmail => Some(crate::adapters::home().join(".gmail-cli/config.toml")),
        ClientKind::Gdoc => Some(crate::adapters::home().join(".gdoc/config.toml")),
        ClientKind::Gworkspace => Some(crate::adapters::home().join(".gworkspace/config.toml")),
        _ => None,
    }
}

pub fn cli_config_path_for_client(c: &ClientConfig) -> Option<PathBuf> {
    if let Some(p) = &c.cli_config_path {
        return Some(expand_tilde(p));
    }
    cli_config_path_for(c.kind)
}

pub fn env_path_for_client(c: &ClientConfig) -> Option<PathBuf> {
    if let Some(p) = &c.env_path {
        return Some(expand_tilde(p));
    }
    match c.kind {
        ClientKind::Nest => Some(crate::adapters::nest::default_env_path()),
        ClientKind::Spotify => Some(crate::adapters::spotify::default_env_path()),
        _ => None,
    }
}

pub fn state_dir_for_client(c: &ClientConfig) -> Option<PathBuf> {
    if let Some(p) = &c.state_dir {
        return Some(expand_tilde(p));
    }
    match c.kind {
        ClientKind::Alexa => Some(crate::adapters::alexa::default_state_dir()),
        _ => None,
    }
}

pub fn creds_dir_for_client(c: &ClientConfig) -> Option<PathBuf> {
    if let Some(p) = &c.creds_dir {
        return Some(expand_tilde(p));
    }
    match c.kind {
        ClientKind::GoogleAds => Some(crate::adapters::google_ads::default_creds_dir()),
        _ => None,
    }
}

#[cfg(test)]
pub fn tokens_dir() -> PathBuf {
    crate::adapters::home().join(".gmail-cli/tokens")
}

#[cfg(test)]
pub fn token_path_for(account: &str) -> Option<PathBuf> {
    token_path_in(&tokens_dir(), account)
}

/// Path of a mailbox's token file under `dir`, or `None` when the
/// account name is not safe to use as a path component. The one guard both
/// `Target` construction sites (`adapters::build`, `web::reauth`) must go
/// through — every `check_cmd` and file write downstream assumes the account
/// already passed `is_valid_account`.
pub fn token_path_in(dir: &Path, account: &str) -> Option<PathBuf> {
    is_valid_account(account).then(|| dir.join(format!("{account}.json")))
}

/// Pure core of `groups`, taking per-client discovery results so every
/// configured multi-account client stays independent and testable without
/// touching `$HOME`.
pub fn groups_from_client_map(
    cfg: &Config,
    by_client: &HashMap<String, (Vec<String>, Option<String>)>,
) -> Vec<ClientGroup> {
    cfg.client
        .iter()
        .map(|c| match c.kind {
            ClientKind::Gmail | ClientKind::Gdoc | ClientKind::Gworkspace => {
                let (raw_accounts, default) = by_client
                    .get(&c.name)
                    .map(|(a, d)| (a.as_slice(), d.as_deref()))
                    .unwrap_or((&[], None));
                let accounts: Vec<String> = raw_accounts
                    .iter()
                    .filter(|a| {
                        if is_valid_account(a) {
                            true
                        } else {
                            eprintln!("authd: ignoring unusable account name: {a:?}");
                            false
                        }
                    })
                    .cloned()
                    .collect();
                let tokens_dir = tokens_dir_for_client(c);
                let credentials_path = Some(credentials_path_for_client(c));
                let cli_config_path = cli_config_path_for_client(c);
                let targets = accounts
                    .iter()
                    .map(|a| Target {
                        key: target_key(&c.name, Some(a)),
                        client: c.name.clone(),
                        account: Some(a.clone()),
                        kind: c.kind,
                        check_cmd: format!("{} --account {}", c.check_cmd, shell_quote(a)),
                        check_interval_mins: c.check_interval_mins,
                        reauth_hint: c.reauth_hint.clone(),
                        is_default: default.is_some_and(|d| d.eq_ignore_ascii_case(a)),
                        tokens_dir: tokens_dir.clone(),
                        credentials_path: credentials_path.clone(),
                        cli_config_path: cli_config_path.clone(),
                        env_path: None,
                        state_dir: None,
                        creds_dir: None,
                        login_hint: None,
                    })
                    .collect::<Vec<_>>();
                let default_ok = default
                    .is_some_and(|d| accounts.iter().any(|a| a.eq_ignore_ascii_case(d)));
                let warning = (targets.len() >= 2 && !default_ok).then(|| {
                    format!(
                        "no default account set — bare `{0}` commands will fail; \
                         click \"Set default\" below or run: {0} set-account-default <email>",
                        c.name
                    )
                });
                ClientGroup {
                    name: c.name.clone(),
                    kind: c.kind,
                    supports_add: true,
                    supports_default: true,
                    default_account: default.map(str::to_string),
                    warning,
                    targets,
                }
            }
            _ => ClientGroup {
                name: c.name.clone(),
                kind: c.kind,
                supports_add: false,
                supports_default: false,
                default_account: None,
                warning: None,
                targets: vec![Target {
                    key: target_key(&c.name, None),
                    client: c.name.clone(),
                    account: None,
                    kind: c.kind,
                    check_cmd: c.check_cmd.clone(),
                    check_interval_mins: c.check_interval_mins,
                    reauth_hint: c.reauth_hint.clone(),
                    is_default: false,
                    tokens_dir: None,
                    credentials_path: None,
                    cli_config_path: None,
                    env_path: env_path_for_client(c),
                    state_dir: state_dir_for_client(c),
                    creds_dir: creds_dir_for_client(c),
                    login_hint: c.login_hint.clone(),
                }],
            },
        })
        .collect()
}

#[cfg(test)]
pub fn groups_from(cfg: &Config, accounts: &[String], default: Option<&str>) -> Vec<ClientGroup> {
    let mut by_client = HashMap::new();
    for c in &cfg.client {
        if matches!(c.kind, ClientKind::Gmail | ClientKind::Gdoc | ClientKind::Gworkspace) {
            by_client.insert(
                c.name.clone(),
                (accounts.to_vec(), default.map(str::to_string)),
            );
        }
    }
    groups_from_client_map(cfg, &by_client)
}

#[cfg(test)]
pub fn expand_from(cfg: &Config, accounts: &[String], default: Option<&str>) -> Vec<Target> {
    groups_from(cfg, accounts, default)
        .into_iter()
        .flat_map(|g| g.targets)
        .collect()
}

fn discover_by_client(cfg: &Config) -> HashMap<String, (Vec<String>, Option<String>)> {
    let mut by_client = HashMap::new();
    for c in &cfg.client {
        if matches!(c.kind, ClientKind::Gmail | ClientKind::Gdoc | ClientKind::Gworkspace) {
            let accounts = tokens_dir_for_client(c)
                .map(|d| discover_accounts_in(&d))
                .unwrap_or_default();
            let default = cli_config_path_for_client(c).and_then(|p| default_account_from(&p));
            by_client.insert(c.name.clone(), (accounts, default));
        }
    }
    by_client
}

/// Live view: discovery runs on every call. Both are cheap filesystem reads,
/// deliberately not a CLI subprocess — no 60s timeout in the request
/// path, and it still enumerates when the CLI itself is broken.
pub fn groups(cfg: &Config) -> Vec<ClientGroup> {
    let by_client = discover_by_client(cfg);
    groups_from_client_map(cfg, &by_client)
}

pub fn expand(cfg: &Config) -> Vec<Target> {
    groups(cfg).into_iter().flat_map(|g| g.targets).collect()
}

/// True when every configured client produced at least one target this run.
///
/// `discover_accounts_in` returns an empty `Vec` both when a client genuinely
/// has zero accounts AND when its tokens directory failed to read (the error
/// is swallowed) — the two cases are indistinguishable from here. Since a
/// zero-target client might just be a transient discovery failure, callers
/// should treat `false` as "do not prune": pruning on a spurious empty
/// discovery would delete live state (history, last_ok, error_notified) for
/// accounts that are still configured but momentarily undiscoverable.
pub fn safe_to_prune(groups: &[ClientGroup]) -> bool {
    groups.iter().all(|g| !g.targets.is_empty())
}

/// Resolve a user-supplied identifier to a target key: an exact key wins,
/// otherwise a client name that maps to exactly one target. Ambiguous client
/// names resolve to None rather than guessing.
pub fn resolve_key(targets: &[Target], arg: &str) -> Option<String> {
    if targets.iter().any(|t| t.key == arg) {
        return Some(arg.to_string());
    }
    let mut matches = targets.iter().filter(|t| t.client == arg);
    let first = matches.next()?;
    matches.next().is_none().then(|| first.key.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClientConfig, ClientKind, Config, NotifyConfig, ServerConfig};

    fn mk_client(name: &str, kind: ClientKind, check_cmd: &str, interval: u64, hint: &str) -> ClientConfig {
        ClientConfig {
            name: name.into(),
            kind,
            check_cmd: check_cmd.into(),
            check_interval_mins: interval,
            reauth_hint: hint.into(),
            env_path: None,
            tokens_dir: None,
            credentials_path: None,
            cli_config_path: None,
            state_dir: None,
            creds_dir: None,
            login_hint: None,
        }
    }

    fn test_cfg() -> Config {
        Config {
            server: ServerConfig {
                port: 0,
                public_url: "http://localhost".into(),
                title: None,
                state_path: None,
                access_team_domain: "t".into(),
                access_aud: "".into(),
                allowed_emails: vec!["a@example.com".into()],
            },
            notify: NotifyConfig { cmd: "true".into() },
            client: vec![
                mk_client("gmail-cli", ClientKind::Gmail, "gmail-cli status", 60, "hint-g"),
                mk_client("alexa-announce", ClientKind::Alexa, "alexa devices", 360, "hint-a"),
            ],
        }
    }

    #[test]
    fn valid_accounts_accepted() {
        assert!(is_valid_account("alice@example.com"));
        assert!(is_valid_account("first.last+tag@sub.example.co.uk"));
    }

    #[test]
    fn invalid_accounts_rejected() {
        assert!(!is_valid_account(""));
        assert!(!is_valid_account("noatsign"));
        assert!(!is_valid_account("two@at@signs.com"));
        assert!(!is_valid_account("../../etc/passwd@x.com"));
        assert!(!is_valid_account("a/b@x.com"));
        assert!(!is_valid_account("a\\b@x.com"));
        assert!(!is_valid_account("a'b@x.com"));
        assert!(!is_valid_account("a\"b@x.com"));
        assert!(!is_valid_account("a b@x.com"));
        assert!(!is_valid_account("a\nb@x.com"));
        assert!(!is_valid_account("a$(id)@x.com"));
        assert!(!is_valid_account("a;id@x.com"));
        assert!(!is_valid_account("a`id`@x.com"));
        assert!(!is_valid_account(&format!("{}@x.com", "a".repeat(260))));
    }

    #[test]
    fn shell_quote_wraps_in_single_quotes() {
        assert_eq!(shell_quote("alice@example.com"), "'alice@example.com'");
    }

    #[test]
    fn discovers_and_sorts_account_files() {
        let dir = std::env::temp_dir().join(format!("authd-disc-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        for f in [
            "work@example.com.json",
            "alice@example.com.json",
            "notes.txt",
            "bad name@x.json",
        ] {
            std::fs::write(dir.join(f), "{}").unwrap();
        }
        let got = discover_accounts_in(&dir);
        assert_eq!(
            got,
            vec!["alice@example.com".to_string(), "work@example.com".to_string()]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_dir_discovers_nothing() {
        assert!(discover_accounts_in(Path::new("/nonexistent/authd/tokens")).is_empty());
    }

    #[test]
    fn reads_default_account_from_cli_config() {
        let p = std::env::temp_dir().join(format!("authd-cfg-{}.toml", rand::random::<u32>()));
        std::fs::write(
            &p,
            "[defaults]\naccount = \"alice@example.com\"\noutput_format = \"text\"\n",
        )
        .unwrap();
        assert_eq!(default_account_from(&p).as_deref(), Some("alice@example.com"));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn missing_or_defaultless_config_yields_none() {
        assert_eq!(
            default_account_from(Path::new("/nonexistent/gmail-cli/config.toml")),
            None
        );
        let p = std::env::temp_dir().join(format!("authd-cfg2-{}.toml", rand::random::<u32>()));
        std::fs::write(&p, "[display]\nshow_labels = true\n").unwrap();
        assert_eq!(default_account_from(&p), None);
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn key_format_uses_colon_separator() {
        assert_eq!(target_key("gmail-cli", Some("a@example.com")), "gmail-cli:a@example.com");
        assert_eq!(target_key("alexa-announce", None), "alexa-announce");
        assert!(!target_key("gmail-cli", Some("a@example.com")).contains('/'));
    }

    #[test]
    fn gmail_expands_one_target_per_account_with_account_flag() {
        let accts = vec!["work@example.com".to_string(), "alice@example.com".to_string()];
        let gs = groups_from(&test_cfg(), &accts, Some("alice@example.com"));
        let g = &gs[0];
        assert_eq!(g.name, "gmail-cli");
        assert!(g.supports_add);
        assert_eq!(g.targets.len(), 2);
        assert_eq!(g.targets[0].key, "gmail-cli:work@example.com");
        assert_eq!(g.targets[0].check_cmd, "gmail-cli status --account 'work@example.com'");
        assert!(!g.targets[0].is_default);
        assert!(g.targets[1].is_default);
        assert_eq!(g.targets[1].reauth_hint, "hint-g");
        assert_eq!(g.targets[1].check_interval_mins, 60);
    }

    #[test]
    fn groups_from_drops_invalid_accounts_before_building_check_cmd() {
        let accts = vec![
            "evil'; rm -rf /; #@x.com".to_string(),
            "alice@example.com".to_string(),
        ];
        let gs = groups_from(&test_cfg(), &accts, None);
        let g = &gs[0];
        assert_eq!(g.name, "gmail-cli");
        assert_eq!(g.targets.len(), 1);
        assert_eq!(g.targets[0].key, "gmail-cli:alice@example.com");
        assert_eq!(g.targets[0].check_cmd, "gmail-cli status --account 'alice@example.com'");
        assert!(g.targets.iter().all(|t| !t.check_cmd.contains("rm -rf")));
    }

    #[test]
    fn non_gmail_yields_exactly_one_accountless_target() {
        let gs = groups_from(&test_cfg(), &[], None);
        let g = &gs[1];
        assert_eq!(g.name, "alexa-announce");
        assert!(!g.supports_add);
        assert_eq!(g.targets.len(), 1);
        assert_eq!(g.targets[0].key, "alexa-announce");
        assert_eq!(g.targets[0].account, None);
        assert_eq!(g.targets[0].check_cmd, "alexa devices");
        assert_eq!(g.warning, None);
    }

    #[test]
    fn nest_spotify_google_ads_yield_accountless_targets_with_custom_paths() {
        let mut cfg = test_cfg();
        let mut nest = mk_client("nest-sdm", ClientKind::Nest, "", 360, "hint-n");
        nest.env_path = Some("/opt/nest/.env".into());
        let mut spot = mk_client("spotify", ClientKind::Spotify, "", 360, "hint-s");
        spot.env_path = Some("/opt/spotify/.env".into());
        let mut gads = mk_client("google-ads", ClientKind::GoogleAds, "", 360, "hint-ga");
        gads.creds_dir = Some("/opt/creds".into());
        gads.login_hint = Some("ads@example.com".into());
        cfg.client.extend([nest, spot, gads]);

        let gs = groups_from(&cfg, &[], None);
        assert_eq!(gs[2].targets[0].env_path.as_deref(), Some(Path::new("/opt/nest/.env")));
        assert_eq!(gs[3].targets[0].env_path.as_deref(), Some(Path::new("/opt/spotify/.env")));
        assert_eq!(gs[4].targets[0].creds_dir.as_deref(), Some(Path::new("/opt/creds")));
        assert_eq!(gs[4].targets[0].login_hint.as_deref(), Some("ads@example.com"));
    }

    #[test]
    fn zero_accounts_yields_empty_gmail_group_not_an_error() {
        let gs = groups_from(&test_cfg(), &[], None);
        assert_eq!(gs[0].targets.len(), 0);
        assert_eq!(gs[0].warning, None);
    }

    #[test]
    fn multiple_accounts_without_valid_default_warns() {
        let accts = vec!["a@example.com".to_string(), "b@example.com".to_string()];
        let none = groups_from(&test_cfg(), &accts, None);
        assert!(none[0].warning.as_deref().unwrap().contains("no default account"));

        let stale = groups_from(&test_cfg(), &accts, Some("gone@example.com"));
        assert!(stale[0].warning.is_some());

        let ok = groups_from(&test_cfg(), &accts, Some("a@example.com"));
        assert_eq!(ok[0].warning, None);

        let single = groups_from(&test_cfg(), &["a@example.com".to_string()], None);
        assert_eq!(single[0].warning, None);
    }

    #[test]
    fn expand_flattens_all_groups() {
        let accts = vec!["a@example.com".to_string()];
        let ts = expand_from(&test_cfg(), &accts, Some("a@example.com"));
        assert_eq!(ts.len(), 2);
        assert_eq!(ts[0].key, "gmail-cli:a@example.com");
        assert_eq!(ts[1].key, "alexa-announce");
    }

    #[test]
    fn casing_mismatched_default_still_matches() {
        let accts = vec!["Work@Example.com".to_string()];
        let gs = groups_from(&test_cfg(), &accts, Some("work@example.com"));
        assert!(gs[0].targets[0].is_default);

        let accts2 = vec!["Work@Example.com".to_string(), "b@example.com".to_string()];
        let gs2 = groups_from(&test_cfg(), &accts2, Some("work@example.com"));
        assert_eq!(gs2[0].warning, None);
    }

    #[test]
    fn token_path_in_applies_the_same_guard_as_is_valid_account() {
        let dir = Path::new("/tmp/authd-fake-tokens");
        assert_eq!(
            token_path_in(dir, "alice@example.com"),
            Some(dir.join("alice@example.com.json"))
        );
        assert_eq!(token_path_in(dir, "../../etc/passwd"), None);
        assert_eq!(token_path_in(dir, "a/b@example.com"), None);
        assert_eq!(token_path_in(dir, ""), None);
    }

    #[test]
    fn safe_to_prune_true_when_every_client_has_a_target() {
        let accts = vec!["a@example.com".to_string()];
        let gs = groups_from(&test_cfg(), &accts, Some("a@example.com"));
        assert!(safe_to_prune(&gs));
    }

    #[test]
    fn safe_to_prune_false_when_a_client_has_zero_targets() {
        let gs = groups_from(&test_cfg(), &[], None);
        assert_eq!(gs[0].targets.len(), 0);
        assert!(!safe_to_prune(&gs));
    }

    #[test]
    fn resolve_key_accepts_exact_key_or_unambiguous_client_name() {
        let ts = expand_from(&test_cfg(), &["a@example.com".to_string()], Some("a@example.com"));
        assert_eq!(resolve_key(&ts, "gmail-cli:a@example.com").as_deref(), Some("gmail-cli:a@example.com"));
        assert_eq!(resolve_key(&ts, "alexa-announce").as_deref(), Some("alexa-announce"));
        assert_eq!(resolve_key(&ts, "gmail-cli").as_deref(), Some("gmail-cli:a@example.com"));
        assert_eq!(resolve_key(&ts, "nope"), None);

        let ts2 = expand_from(
            &test_cfg(),
            &["a@example.com".into(), "b@example.com".into()],
            Some("a@example.com"),
        );
        assert_eq!(resolve_key(&ts2, "gmail-cli"), None);
    }

    #[test]
    fn gdoc_expands_independently_of_gmail_with_its_own_accounts_and_warning() {
        let mut cfg = test_cfg();
        cfg.client.push(mk_client("gdoc", ClientKind::Gdoc, "gdoc status", 60, "hint-gdoc"));
        let mut map = HashMap::new();
        map.insert(
            "gmail-cli".into(),
            (vec!["mail@example.com".into()], Some("mail@example.com".into())),
        );
        map.insert(
            "gdoc".into(),
            (vec!["doc1@example.com".into(), "doc2@example.com".into()], None),
        );
        let gs = groups_from_client_map(&cfg, &map);
        let gmail_g = &gs[0];
        let gdoc_g = &gs[2];

        assert_eq!(gmail_g.targets.len(), 1);
        assert_eq!(gmail_g.targets[0].key, "gmail-cli:mail@example.com");
        assert_eq!(gmail_g.warning, None);

        assert_eq!(gdoc_g.name, "gdoc");
        assert!(gdoc_g.supports_add);
        assert_eq!(gdoc_g.targets.len(), 2);
        assert_eq!(gdoc_g.targets[0].key, "gdoc:doc1@example.com");
        assert_eq!(gdoc_g.targets[0].check_cmd, "gdoc status --account 'doc1@example.com'");
        assert!(gdoc_g
            .warning
            .as_deref()
            .unwrap()
            .contains("gdoc set-account-default"));
    }

    #[test]
    fn set_default_account_creates_missing_file_and_parent_dirs() {
        let dir = std::env::temp_dir().join(format!("authd-setdef-new-{}", rand::random::<u32>()));
        let cfg_path = dir.join("nested").join("config.toml");
        set_default_account_in(&cfg_path, "alice@example.com").unwrap();
        assert_eq!(default_account_from(&cfg_path).as_deref(), Some("alice@example.com"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn set_default_account_preserves_existing_sections_and_keys() {
        let dir = std::env::temp_dir().join(format!("authd-setdef-keep-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        std::fs::write(
            &cfg_path,
            "[defaults]\naccount = \"old@example.com\"\noutput_format = \"text\"\nmax_results = 10\n\n[display]\nshow_labels = true\n",
        )
        .unwrap();

        set_default_account_in(&cfg_path, "new@example.com").unwrap();

        assert_eq!(default_account_from(&cfg_path).as_deref(), Some("new@example.com"));
        let parsed: toml::Table =
            toml::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(parsed["defaults"]["output_format"].as_str(), Some("text"));
        assert_eq!(parsed["defaults"]["max_results"].as_integer(), Some(10));
        assert_eq!(parsed["display"]["show_labels"].as_bool(), Some(true));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn set_default_account_adds_defaults_section_when_absent() {
        let dir = std::env::temp_dir().join(format!("authd-setdef-add-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        std::fs::write(&cfg_path, "[display]\nshow_labels = false\n").unwrap();

        set_default_account_in(&cfg_path, "a@example.com").unwrap();

        assert_eq!(default_account_from(&cfg_path).as_deref(), Some("a@example.com"));
        let parsed: toml::Table =
            toml::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(parsed["display"]["show_labels"].as_bool(), Some(false));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn set_default_account_rejects_invalid_account_without_writing() {
        let dir = std::env::temp_dir().join(format!("authd-setdef-inv-{}", rand::random::<u32>()));
        let cfg_path = dir.join("config.toml");
        assert!(set_default_account_in(&cfg_path, "../../etc/passwd").is_err());
        assert!(set_default_account_in(&cfg_path, "not-an-email").is_err());
        assert!(!cfg_path.exists());
    }

    #[test]
    fn set_default_account_rejects_corrupt_toml_without_clobbering() {
        let dir = std::env::temp_dir().join(format!("authd-setdef-bad-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        std::fs::write(&cfg_path, "defaults = \"not-a-table\"\n").unwrap();
        assert!(set_default_account_in(&cfg_path, "a@example.com").is_err());
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            "defaults = \"not-a-table\"\n"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
