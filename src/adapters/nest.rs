use crate::adapters::Adapter;
use crate::store::{CheckOutcome, TokenInfo};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Default path for the Nest SDM `.env` file. Override per client via
/// `env_path` in `config.toml`.
pub fn default_env_path() -> PathBuf {
    crate::adapters::home().join(".config/nest-sdm/.env")
}

/// Keys required for Google Smart Device Management (SDM) OAuth probing and re-auth.
pub const REQUIRED_KEYS: [&str; 4] = [
    "SDM_CLIENT_ID",
    "SDM_CLIENT_SECRET",
    "SDM_PROJECT_ID",
    "SDM_REFRESH_TOKEN",
];

/// Minimal dotenv reader: KEY=VALUE lines, first '=' splits, '#'-comment and
/// blank lines skipped, empty values treated as absent.
pub fn parse_env(path: &Path) -> HashMap<String, String> {
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    let mut out = HashMap::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let (k, v) = (k.trim(), v.trim());
            if !k.is_empty() && !v.is_empty() {
                out.insert(k.to_string(), v.to_string());
            }
        }
    }
    out
}

pub struct NestAdapter {
    pub env_path: PathBuf,
}

fn missing_keys(env: &HashMap<String, String>) -> Vec<&'static str> {
    REQUIRED_KEYS
        .iter()
        .filter(|k| !env.contains_key(**k))
        .copied()
        .collect()
}

pub type PostStatus = dyn Fn(&str, &[(&str, &str)]) -> anyhow::Result<(u16, String)>;

/// POST a form and return (status, body). 4xx/5xx are returned as data so the
/// probe can inspect OAuth error bodies such as `invalid_grant`. Only transport
/// failures return `Err`.
pub fn post_form_status(url: &str, form: &[(&str, &str)]) -> anyhow::Result<(u16, String)> {
    match ureq::post(url).send_form(form) {
        Ok(resp) => {
            let code = resp.status();
            Ok((code, resp.into_string()?))
        }
        Err(ureq::Error::Status(code, resp)) => {
            Ok((code, resp.into_string().unwrap_or_default()))
        }
        Err(e) => Err(anyhow::anyhow!("POST {url}: transport error: {e}")),
    }
}

/// Liveness verdict from the token endpoint's response. `AuthFail` is returned
/// only for errors indicating the grant is dead and requires re-consent (e.g.
/// Google Testing-mode consent screens revoking refresh tokens after 7 days).
pub fn classify_probe(result: &anyhow::Result<(u16, String)>) -> CheckOutcome {
    match result {
        Ok((200, _)) => CheckOutcome::Pass,
        Ok((code, body)) => {
            let b = body.to_lowercase();
            let auth_dead = (*code == 400 || *code == 401)
                && (b.contains("invalid_grant") || b.contains("invalid_client"));
            let detail = format!("HTTP {code}: {}", crate::store::redact(body));
            if auth_dead {
                CheckOutcome::AuthFail(detail)
            } else {
                CheckOutcome::TransientFail(detail)
            }
        }
        Err(e) => CheckOutcome::TransientFail(format!("{e}")),
    }
}

/// Decision core of `check()`, with the HTTP POST injectable for tests. The
/// minted access token is discarded — this is liveness only, nothing cached.
pub fn check_outcome(env_path: &Path, post: &PostStatus) -> CheckOutcome {
    let env = parse_env(env_path);
    let missing = missing_keys(&env);
    if !missing.is_empty() {
        return CheckOutcome::AuthFail(format!(
            "missing {} — press Re-authorize",
            missing.join(", ")
        ));
    }
    classify_probe(&post(
        crate::adapters::gmail::TOKEN_URL,
        &[
            ("client_id", env["SDM_CLIENT_ID"].as_str()),
            ("client_secret", env["SDM_CLIENT_SECRET"].as_str()),
            ("refresh_token", env["SDM_REFRESH_TOKEN"].as_str()),
            ("grant_type", "refresh_token"),
        ],
    ))
}

/// Replace (or append) `KEY=value` in a dotenv file, preserving every other
/// line byte-for-byte. A commented-out placeholder (`# KEY=...`) counts as
/// the line to replace, and only the first matching line is rewritten. Uses a
/// unique temp file + atomic rename with mode 0600. Callers must never log `value`.
pub fn write_env_var(path: &Path, key: &str, value: &str) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(anyhow::anyhow!("reading {}: {e}", path.display())),
    };
    let mut out: Vec<String> = Vec::with_capacity(raw.lines().count() + 1);
    let mut replaced = false;
    for line in raw.lines() {
        let name = line
            .split('=')
            .next()
            .unwrap_or("")
            .trim_start_matches(['#', ' '])
            .trim();
        if !replaced && name == key {
            out.push(format!("{key}={value}"));
            replaced = true;
        } else {
            out.push(line.to_string());
        }
    }
    if !replaced {
        out.push(format!("{key}={value}"));
    }
    let mut content = out.join("\n");
    content.push('\n');

    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(format!(".{}.{:x}.tmp", std::process::id(), rand::random::<u32>()));
    let tmp_path = PathBuf::from(tmp_name);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

impl Adapter for NestAdapter {
    fn inspect(&self) -> TokenInfo {
        let missing = missing_keys(&parse_env(&self.env_path));
        if missing.is_empty() {
            TokenInfo {
                expires_at: None,
                configured: true,
                detail: Some("refresh token present".into()),
            }
        } else {
            TokenInfo {
                expires_at: None,
                configured: false,
                detail: Some(format!(
                    "missing {} — press Re-authorize",
                    missing.join(", ")
                )),
            }
        }
    }

    fn check(&self) -> (CheckOutcome, bool) {
        (check_outcome(&self.env_path, &post_form_status), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("authd-nest-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    pub(super) const FULL_ENV: &str = "\
# Google SDM creds — fixture, not real
SDM_CLIENT_ID=000000000000-fixture.apps.googleusercontent.com
SDM_CLIENT_SECRET=GOCSPX-FIXTURE-SECRET
SDM_PROJECT_ID=00000000-0000-0000-0000-000000000000

SDM_REFRESH_TOKEN=1//FIXTURE-REFRESH
";

    #[test]
    fn parse_env_reads_kv_skips_comments_and_blanks() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, "# comment\n\nA=1\nB=x=y\n  C  =  spaced  \nBAD_NO_EQ\nEMPTY=\n")
            .unwrap();
        let env = parse_env(&p);
        assert_eq!(env.get("A").map(String::as_str), Some("1"));
        assert_eq!(env.get("B").map(String::as_str), Some("x=y"));
        assert_eq!(env.get("C").map(String::as_str), Some("spaced"));
        assert!(!env.contains_key("BAD_NO_EQ"));
        assert!(!env.contains_key("EMPTY"));
        assert!(!env.contains_key("# comment"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn parse_env_missing_file_is_empty() {
        assert!(parse_env(Path::new("/nonexistent/authd/nest/.env")).is_empty());
    }

    #[test]
    fn inspect_configured_when_all_keys_present() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, FULL_ENV).unwrap();
        let t = NestAdapter { env_path: p }.inspect();
        assert!(t.configured);
        assert_eq!(t.expires_at, None);
        let detail = t.detail.unwrap();
        assert!(!detail.contains("FIXTURE"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn inspect_unconfigured_names_missing_keys_not_values() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, "SDM_CLIENT_ID=x\nSDM_PROJECT_ID=y\n").unwrap();
        let t = NestAdapter { env_path: p }.inspect();
        assert!(!t.configured);
        let detail = t.detail.unwrap();
        assert!(detail.contains("SDM_CLIENT_SECRET"));
        assert!(detail.contains("SDM_REFRESH_TOKEN"));
        assert!(detail.contains("Re-authorize"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn inspect_missing_file_unconfigured() {
        let t = NestAdapter {
            env_path: "/nonexistent/authd/nest/.env".into(),
        }
        .inspect();
        assert!(!t.configured);
    }

    fn ok200() -> anyhow::Result<(u16, String)> {
        Ok((200, r#"{"access_token":"ya29.FAKE","expires_in":3599}"#.into()))
    }

    #[test]
    fn classify_probe_matrix() {
        assert!(matches!(classify_probe(&ok200()), CheckOutcome::Pass));
        let dead: anyhow::Result<(u16, String)> = Ok((
            400,
            r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#
                .into(),
        ));
        match classify_probe(&dead) {
            CheckOutcome::AuthFail(d) => {
                assert!(d.contains("invalid_grant"));
                assert!(d.contains("400"));
            }
            other => panic!("expected AuthFail, got {other:?}"),
        }
        let bad_client: anyhow::Result<(u16, String)> =
            Ok((401, r#"{"error":"invalid_client"}"#.into()));
        assert!(matches!(classify_probe(&bad_client), CheckOutcome::AuthFail(_)));
        let other400: anyhow::Result<(u16, String)> =
            Ok((400, r#"{"error":"unsupported_grant_type"}"#.into()));
        assert!(matches!(classify_probe(&other400), CheckOutcome::TransientFail(_)));
        let flaky: anyhow::Result<(u16, String)> = Ok((503, "Service Unavailable".into()));
        assert!(matches!(classify_probe(&flaky), CheckOutcome::TransientFail(_)));
        let transport: anyhow::Result<(u16, String)> = Err(anyhow::anyhow!("connection refused"));
        assert!(matches!(classify_probe(&transport), CheckOutcome::TransientFail(_)));
    }

    #[test]
    fn classify_probe_redacts_token_material_in_body() {
        let leaky: anyhow::Result<(u16, String)> =
            Ok((400, "invalid_grant for 1//SECRET-REFRESH-VALUE".into()));
        match classify_probe(&leaky) {
            CheckOutcome::AuthFail(d) => {
                assert!(!d.contains("SECRET"), "leaked: {d}");
                assert!(d.contains("[REDACTED]"));
            }
            other => panic!("expected AuthFail, got {other:?}"),
        }
    }

    #[test]
    fn check_outcome_posts_refresh_grant_with_env_creds() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, FULL_ENV).unwrap();
        let post = |url: &str, form: &[(&str, &str)]| -> anyhow::Result<(u16, String)> {
            assert_eq!(url, crate::adapters::gmail::TOKEN_URL);
            assert!(form.contains(&("grant_type", "refresh_token")));
            assert!(form.contains(&("refresh_token", "1//FIXTURE-REFRESH")));
            assert!(form.iter().any(|(k, _)| *k == "client_id"));
            assert!(form.iter().any(|(k, _)| *k == "client_secret"));
            ok200()
        };
        assert!(matches!(check_outcome(&p, &post), CheckOutcome::Pass));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn check_outcome_unconfigured_is_authfail_without_probing() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, "SDM_CLIENT_ID=x\n").unwrap();
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<(u16, String)> {
            panic!("must not probe when creds are missing");
        };
        match check_outcome(&p, &post) {
            CheckOutcome::AuthFail(m) => assert!(m.contains("SDM_REFRESH_TOKEN")),
            other => panic!("expected AuthFail, got {other:?}"),
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn write_env_var_replaces_live_line_preserving_everything_else() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, FULL_ENV).unwrap();
        write_env_var(&p, "SDM_REFRESH_TOKEN", "1//NEW-TOKEN").unwrap();
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(after.contains("SDM_REFRESH_TOKEN=1//NEW-TOKEN"));
        assert!(!after.contains("1//FIXTURE-REFRESH"));
        assert!(after.contains("# Google SDM creds — fixture, not real"));
        assert!(after.contains("SDM_CLIENT_ID=000000000000-fixture.apps.googleusercontent.com"));
        assert!(after.contains("SDM_CLIENT_SECRET=GOCSPX-FIXTURE-SECRET"));
        assert!(after.contains("\n\nSDM_REFRESH_TOKEN"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn write_env_var_replaces_commented_placeholder() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(
            &p,
            "SDM_CLIENT_ID=x\n# SDM_REFRESH_TOKEN=fill-me-in\nSDM_PROJECT_ID=y\n",
        )
        .unwrap();
        write_env_var(&p, "SDM_REFRESH_TOKEN", "1//NEW").unwrap();
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(after.contains("SDM_REFRESH_TOKEN=1//NEW"));
        assert!(!after.contains("fill-me-in"));
        assert!(!after.contains("# SDM_REFRESH_TOKEN"));
        assert!(after.contains("SDM_PROJECT_ID=y"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn write_env_var_appends_when_absent_and_replaces_first_match_only() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, "SDM_CLIENT_ID=x\n").unwrap();
        write_env_var(&p, "SDM_REFRESH_TOKEN", "1//NEW").unwrap();
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            "SDM_CLIENT_ID=x\nSDM_REFRESH_TOKEN=1//NEW\n"
        );
        std::fs::write(&p, "K=a\nK=b\n").unwrap();
        write_env_var(&p, "K", "c").unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "K=c\nK=b\n");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn write_env_var_sets_0600() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, "A=1\n").unwrap();
        write_env_var(&p, "A", "2").unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn write_env_var_concurrent_writers_never_splice() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, "SDM_CLIENT_ID=x\nSDM_REFRESH_TOKEN=old\n").unwrap();
        let p1 = p.clone();
        let p2 = p.clone();
        let t1 = std::thread::spawn(move || {
            for _ in 0..25 {
                write_env_var(&p1, "SDM_REFRESH_TOKEN", "1//AAAA").unwrap();
            }
        });
        let t2 = std::thread::spawn(move || {
            for _ in 0..25 {
                write_env_var(&p2, "SDM_REFRESH_TOKEN", "1//BBBB-LONGER-VALUE").unwrap();
            }
        });
        t1.join().unwrap();
        t2.join().unwrap();
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(after.starts_with("SDM_CLIENT_ID=x\nSDM_REFRESH_TOKEN=1//"));
        assert!(after.ends_with("AAAA\n") || after.ends_with("BBBB-LONGER-VALUE\n"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn write_env_var_creates_missing_file() {
        let d = tempdir();
        let p = d.join(".env");
        write_env_var(&p, "SDM_REFRESH_TOKEN", "1//NEW").unwrap();
        let content = std::fs::read_to_string(&p).unwrap();
        assert_eq!(content, "SDM_REFRESH_TOKEN=1//NEW\n");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn write_env_var_propagates_read_errors_without_clobbering() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempdir();
        let p = d.join(".env");
        let original_content = "SDM_CLIENT_ID=x\nSDM_REFRESH_TOKEN=old\n";
        std::fs::write(&p, original_content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = write_env_var(&p, "SDM_REFRESH_TOKEN", "1//NEW");
        assert!(result.is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let content = std::fs::read_to_string(&p).unwrap();
        assert_eq!(content, original_content);
        std::fs::remove_dir_all(&d).ok();
    }
}
