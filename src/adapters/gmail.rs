use crate::adapters::{detail_or_exit, Adapter, CHECK_TIMEOUT};
use crate::runner::{run_command, CmdOutput};
use crate::store::{CheckOutcome, TokenInfo};
use anyhow::Context;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredToken {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub email: String,
}

#[derive(Debug, Deserialize)]
pub struct Credentials {
    #[serde(alias = "web")]
    pub installed: InstalledCredentials,
}

#[derive(Debug, Deserialize)]
pub struct InstalledCredentials {
    pub client_id: String,
    pub client_secret: String,
}

pub struct GmailAdapter {
    pub check_cmd: String,
    pub token_path: PathBuf,
    pub creds_path: PathBuf,
}

pub fn read_token(path: &Path) -> anyhow::Result<StoredToken> {
    let raw = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))
}

pub fn write_stored_token(
    path: &Path,
    access_token: &str,
    refresh_token: Option<String>,
    expires_in_secs: i64,
    email: &str,
) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tok = StoredToken {
        access_token: access_token.into(),
        refresh_token,
        expires_at: Some(Utc::now() + chrono::Duration::seconds(expires_in_secs)),
        email: email.into(),
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let json = serde_json::to_string_pretty(&tok)?;
    // Unique temp filename per writer (pid + random) so concurrent writers
    // never truncate each other's temp file; rename publishes atomically.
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
        f.write_all(json.as_bytes())?;
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

pub fn http_post_form(url: &str, form: &[(&str, &str)]) -> anyhow::Result<String> {
    match ureq::post(url).send_form(form) {
        Ok(resp) => Ok(resp.into_string()?),
        Err(ureq::Error::Status(code, resp)) => {
            let body = resp.into_string().unwrap_or_default();
            Err(anyhow::anyhow!(
                "POST {url}: HTTP {code}: {}",
                crate::store::redact(&body)
            ))
        }
        Err(e) => Err(anyhow::anyhow!("POST {url}: {e}")),
    }
}

pub fn is_refresh_auth_fail(err_msg: &str) -> bool {
    let s = err_msg.to_lowercase();
    [
        "invalid_grant",
        "invalid_client",
        "unauthorized",
        "no refresh_token in token file",
    ]
    .iter()
    .any(|m| s.contains(m))
}

pub fn refresh_stored_token(
    token_path: &Path,
    creds_path: &Path,
    post: &dyn Fn(&str, &[(&str, &str)]) -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    let tok = read_token(token_path)?;
    let refresh = tok
        .refresh_token
        .clone()
        .context("no refresh_token in token file")?;
    let raw = std::fs::read_to_string(creds_path)
        .with_context(|| format!("reading {}", creds_path.display()))?;
    let creds: Credentials = serde_json::from_str(&raw).context("parsing credentials.json")?;
    let body = post(
        TOKEN_URL,
        &[
            ("client_id", creds.installed.client_id.as_str()),
            ("client_secret", creds.installed.client_secret.as_str()),
            ("refresh_token", refresh.as_str()),
            ("grant_type", "refresh_token"),
        ],
    )?;
    let resp: serde_json::Value = serde_json::from_str(&body).context("parsing refresh response")?;
    let access = resp["access_token"]
        .as_str()
        .context("no access_token in refresh response")?;
    let expires_in = resp["expires_in"].as_i64().unwrap_or(3600);
    let new_refresh = resp["refresh_token"]
        .as_str()
        .map(String::from)
        .or(Some(refresh));
    write_stored_token(token_path, access, new_refresh, expires_in, &tok.email)
}

pub fn classify(out: &CmdOutput) -> CheckOutcome {
    if out.timed_out {
        return CheckOutcome::TransientFail("check timed out".into());
    }
    match out.exit_code {
        Some(0) => CheckOutcome::Pass,
        Some(2) => CheckOutcome::AuthFail(detail_or_exit(out)),
        Some(3) => CheckOutcome::TransientFail(detail_or_exit(out)),
        _ => {
            let s = format!("{} {}", out.stderr, out.stdout).to_lowercase();
            let authish = [
                "401",
                "unauthorized",
                "invalid_grant",
                "invalid credentials",
                "gmail-cli login",
                "gdoc login",
                "gworkspace login",
            ]
            .iter()
            .any(|m| s.contains(m));
            if authish {
                CheckOutcome::AuthFail(detail_or_exit(out))
            } else {
                CheckOutcome::TransientFail(detail_or_exit(out))
            }
        }
    }
}

impl GmailAdapter {
    pub fn check_with(
        &self,
        post: &dyn Fn(&str, &[(&str, &str)]) -> anyhow::Result<String>,
        run: &dyn Fn(&str) -> CmdOutput,
    ) -> (CheckOutcome, bool) {
        let mut refreshed = false;
        if let Ok(t) = read_token(&self.token_path) {
            // Proactively refresh on hourly ticks even if another tool refreshed
            // mid-hour, while skipping a redundant refresh immediately after an
            // OAuth callback just minted a fresh 60m access token.
            let soon = Utc::now() + chrono::Duration::minutes(55);
            let needs = t.refresh_token.is_some()
                && t.expires_at.map(|e| e < soon).unwrap_or(true);
            if needs {
                match refresh_stored_token(&self.token_path, &self.creds_path, post) {
                    Ok(()) => refreshed = true,
                    Err(e) => {
                        let msg = crate::store::redact(&format!("{e:#}"));
                        eprintln!("authd: google oauth refresh failed: {msg}");
                        if is_refresh_auth_fail(&msg) {
                            return (CheckOutcome::AuthFail(msg), false);
                        }
                    }
                }
            }
        }
        (classify(&run(&self.check_cmd)), refreshed)
    }
}

impl Adapter for GmailAdapter {
    fn inspect(&self) -> TokenInfo {
        match read_token(&self.token_path) {
            Ok(t) => TokenInfo {
                expires_at: t.expires_at,
                configured: true,
                detail: None,
            },
            Err(_) => TokenInfo {
                expires_at: None,
                configured: false,
                detail: Some("token file missing or unreadable".into()),
            },
        }
    }

    fn check(&self) -> (CheckOutcome, bool) {
        self.check_with(&http_post_form, &|cmd| run_command(cmd, &[], CHECK_TIMEOUT))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::CmdOutput;
    use crate::store::CheckOutcome;
    use std::path::Path;

    fn out(code: i32, stderr: &str) -> CmdOutput {
        CmdOutput {
            exit_code: Some(code),
            stdout: String::new(),
            stderr: stderr.into(),
            timed_out: false,
        }
    }

    #[test]
    fn classify_matrix() {
        assert!(matches!(classify(&out(0, "")), CheckOutcome::Pass));
        assert!(matches!(classify(&out(2, "Error: no token")), CheckOutcome::AuthFail(_)));
        assert!(matches!(classify(&out(3, "Error: network")), CheckOutcome::TransientFail(_)));
        assert!(matches!(
            classify(&out(1, "Error: 401 Unauthorized — run gmail-cli login")),
            CheckOutcome::AuthFail(_)
        ));
        assert!(matches!(
            classify(&out(1, "Error: API returned 500")),
            CheckOutcome::TransientFail(_)
        ));
        let t = CmdOutput {
            exit_code: None,
            stdout: "".into(),
            stderr: "".into(),
            timed_out: true,
        };
        assert!(matches!(classify(&t), CheckOutcome::TransientFail(_)));
    }

    #[test]
    fn reads_fixture_token() {
        let t = read_token(Path::new("tests/fixtures/gmail_token_fresh.json")).unwrap();
        assert_eq!(t.email, "alice@example.com");
        assert!(t.expires_at.unwrap() > chrono::Utc::now());
    }

    #[test]
    fn refresh_rewrites_token_preserving_refresh_token() {
        let dir = std::env::temp_dir().join(format!("authd-gmail-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let tok = dir.join("tok.json");
        std::fs::copy("tests/fixtures/gmail_token_stale.json", &tok).unwrap();
        let fake_post = |url: &str, form: &[(&str, &str)]| -> anyhow::Result<String> {
            assert!(url.contains("oauth2.googleapis.com"));
            assert!(form.iter().any(|(k, v)| *k == "grant_type" && *v == "refresh_token"));
            Ok(r#"{"access_token":"ya29.NEW","expires_in":3600}"#.into())
        };
        refresh_stored_token(&tok, Path::new("tests/fixtures/gmail_credentials.json"), &fake_post)
            .unwrap();
        let t = read_token(&tok).unwrap();
        assert_eq!(t.access_token, "ya29.NEW");
        assert_eq!(t.refresh_token.as_deref(), Some("1//FIXTURE-REFRESH"));
        assert!(t.expires_at.unwrap() > chrono::Utc::now());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn concurrent_writes_to_the_same_target_both_complete_and_leave_a_parseable_file() {
        let p = std::env::temp_dir().join(format!("authd-wt-race-{}.json", rand::random::<u32>()));
        let p1 = p.clone();
        let p2 = p.clone();
        let t1 = std::thread::spawn(move || {
            for _ in 0..25 {
                write_stored_token(&p1, "ya29.ONE", Some("1//ONE".into()), 3600, "one@example.com")
                    .unwrap();
            }
        });
        let t2 = std::thread::spawn(move || {
            for _ in 0..25 {
                write_stored_token(
                    &p2,
                    "ya29.TWOTWOTWOTWO",
                    Some("1//TWO-LONGER-REFRESH".into()),
                    3600,
                    "two@example.com",
                )
                .unwrap();
            }
        });
        t1.join().unwrap();
        t2.join().unwrap();

        let t = read_token(&p).unwrap();
        assert!(t.email == "one@example.com" || t.email == "two@example.com");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn write_stored_token_sets_0600() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("authd-wt-{}.json", rand::random::<u32>()));
        write_stored_token(&p, "a", Some("r".into()), 3600, "user@example.com").unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let t = read_token(&p).unwrap();
        assert_eq!(t.email, "user@example.com");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn check_with_returns_authfail_immediately_on_invalid_grant_even_when_cli_passes() {
        let dir = std::env::temp_dir().join(format!("authd-gmail-ig-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let tok = dir.join("tok.json");
        std::fs::copy("tests/fixtures/gmail_token_stale.json", &tok).unwrap();
        let adapter = GmailAdapter {
            check_cmd: "gmail-cli status".into(),
            token_path: tok,
            creds_path: Path::new("tests/fixtures/gmail_credentials.json").into(),
        };
        let failing_post = |_url: &str, _form: &[(&str, &str)]| -> anyhow::Result<String> {
            Err(anyhow::anyhow!(
                r#"POST https://oauth2.googleapis.com/token: HTTP 400: {{"error":"invalid_grant","error_description":"Token has been expired or revoked."}}"#
            ))
        };
        let cli_would_pass = |_cmd: &str| -> CmdOutput {
            panic!("must not run check_cmd when refresh fails with invalid_grant");
        };
        let (outcome, refreshed) = adapter.check_with(&failing_post, &cli_would_pass);
        assert!(!refreshed);
        match outcome {
            CheckOutcome::AuthFail(msg) => assert!(msg.contains("invalid_grant"), "got: {msg}"),
            other => panic!("expected AuthFail, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn check_with_falls_back_to_cli_on_transient_refresh_error() {
        let dir = std::env::temp_dir().join(format!("authd-gmail-tr-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let tok = dir.join("tok.json");
        std::fs::copy("tests/fixtures/gmail_token_stale.json", &tok).unwrap();
        let adapter = GmailAdapter {
            check_cmd: "gmail-cli status".into(),
            token_path: tok,
            creds_path: Path::new("tests/fixtures/gmail_credentials.json").into(),
        };
        let transient_post = |_url: &str, _form: &[(&str, &str)]| -> anyhow::Result<String> {
            Err(anyhow::anyhow!(
                "POST https://oauth2.googleapis.com/token: HTTP 503: Service Unavailable"
            ))
        };
        let cli_pass = |_cmd: &str| -> CmdOutput { out(0, "") };
        let (outcome, refreshed) = adapter.check_with(&transient_post, &cli_pass);
        assert!(!refreshed);
        assert!(matches!(outcome, CheckOutcome::Pass));
        std::fs::remove_dir_all(&dir).ok();
    }
}
