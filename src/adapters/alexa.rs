use crate::adapters::{detail_or_exit, Adapter, CHECK_TIMEOUT};
use crate::runner::{run_command, CmdOutput};
use crate::store::{CheckOutcome, TokenInfo};
use serde::Deserialize;
use std::path::{Path, PathBuf};

const AUTH_MARKERS: [&str; 4] = [
    "announce-auth",
    "cookies look expired",
    "refresh token may be invalid",
    "no alexa remote auth configured",
];

pub fn default_state_dir() -> PathBuf {
    crate::adapters::home().join(".alexa")
}

pub struct AlexaAdapter {
    pub check_cmd: String,
    pub remote_path: PathBuf,
    pub tokens_path: PathBuf,
}

#[derive(Debug, Deserialize, Default)]
struct RemoteState {
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    tld: String,
    #[serde(default)]
    #[allow(dead_code)]
    customer_id: Option<serde_json::Value>,
    #[serde(default)]
    cookies: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    csrf: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct TokensFile {
    #[serde(default)]
    #[allow(dead_code)]
    access_token: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    refresh_token: Option<String>,
    #[serde(default)]
    obtained_at: Option<u64>,
}

/// "age Xm" derived from tokens.json's obtained_at, or "absent" if unreadable.
/// Never includes token values.
fn avs_token_age(tokens_path: &Path) -> String {
    let raw = match std::fs::read_to_string(tokens_path) {
        Ok(r) => r,
        Err(_) => return "absent".into(),
    };
    let t: TokensFile = match serde_json::from_str(&raw) {
        Ok(t) => t,
        Err(_) => return "absent".into(),
    };
    match t.obtained_at {
        Some(secs) => {
            let now = chrono::Utc::now().timestamp().max(0) as u64;
            let age_secs = now.saturating_sub(secs);
            format!("age {}m", age_secs / 60)
        }
        None => "absent".into(),
    }
}

pub fn classify(out: &CmdOutput) -> CheckOutcome {
    if out.timed_out {
        return CheckOutcome::TransientFail("check timed out".into());
    }
    if out.exit_code == Some(0) {
        return CheckOutcome::Pass;
    }
    let s = format!("{} {}", out.stdout, out.stderr).to_lowercase();
    if s.contains("rate_limited") {
        return CheckOutcome::TransientFail(detail_or_exit(out));
    }
    if AUTH_MARKERS.iter().any(|m| s.contains(m)) {
        return CheckOutcome::AuthFail(detail_or_exit(out));
    }
    CheckOutcome::TransientFail(detail_or_exit(out))
}

/// Nulls out `cookies`/`csrf` in the RemoteState file so the alexa CLI's own
/// `ensure_cookies` re-exchanges refresh_token -> cookies on the next run.
/// Returns Ok(true) if the file was rewritten (retry worthwhile), Ok(false)
/// if there was nothing to repair (missing/empty file, or no refresh_token
/// anywhere to exchange with).
pub fn clear_cookies(remote_path: &Path) -> anyhow::Result<bool> {
    let raw = std::fs::read_to_string(remote_path).unwrap_or_default();
    if raw.trim().is_empty() {
        return Ok(false);
    }
    let mut v: serde_json::Value = serde_json::from_str(&raw)?;
    let has_refresh = v.get("refresh_token").and_then(|x| x.as_str()).is_some();
    let tokens_fallback = remote_path
        .parent()
        .map(|d| d.join("tokens.json"))
        .and_then(|p| {
            std::fs::read_to_string(p).ok().and_then(|r| {
                serde_json::from_str::<serde_json::Value>(&r)
                    .ok()
                    .and_then(|t| {
                        t.get("refresh_token")
                            .and_then(|x| x.as_str())
                            .map(String::from)
                    })
            })
        })
        .is_some();
    if !has_refresh && !tokens_fallback {
        return Ok(false);
    }
    v["cookies"] = serde_json::Value::Null;
    v["csrf"] = serde_json::Value::Null;
    std::fs::write(remote_path, serde_json::to_string_pretty(&v)?)?;
    Ok(true)
}

impl Adapter for AlexaAdapter {
    fn inspect(&self) -> TokenInfo {
        let raw = std::fs::read_to_string(&self.remote_path).unwrap_or_default();
        let remote: Option<RemoteState> = if raw.trim().is_empty() {
            None
        } else {
            serde_json::from_str(&raw).ok()
        };
        let configured = remote
            .as_ref()
            .map(|r| r.cookies.is_some() || r.refresh_token.is_some())
            .unwrap_or(false);
        if !configured {
            return TokenInfo {
                expires_at: None,
                configured: false,
                detail: Some("announcement auth not configured — run announce-login".into()),
            };
        }
        let r = remote.expect("configured implies remote parsed");
        let cookies_set = r.cookies.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
        let avs_age = avs_token_age(&self.tokens_path);
        TokenInfo {
            expires_at: None,
            configured: true,
            detail: Some(format!(
                "cookies {}; AVS token {}",
                if cookies_set { "set" } else { "absent" },
                avs_age
            )),
        }
    }

    fn check(&self) -> (CheckOutcome, bool) {
        let first = classify(&run_command(&self.check_cmd, &[], CHECK_TIMEOUT));
        if let CheckOutcome::AuthFail(_) = &first {
            if clear_cookies(&self.remote_path).unwrap_or(false) {
                let second = classify(&run_command(&self.check_cmd, &[], CHECK_TIMEOUT));
                let repaired = matches!(second, CheckOutcome::Pass);
                return (second, repaired);
            }
        }
        (first, false)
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
        assert!(matches!(
            classify(&out(
                1,
                "device list returned 401; website cookies look expired — re-run 'alexa announce-auth --refresh-token <Atzr|...>'"
            )),
            CheckOutcome::AuthFail(_)
        ));
        assert!(matches!(
            classify(&out(
                1,
                "no Alexa Remote auth configured — run 'alexa announce-auth --refresh-token <Atzr|...>'"
            )),
            CheckOutcome::AuthFail(_)
        ));
        assert!(matches!(
            classify(&out(1, "RATE_LIMITED: still throttled after retries")),
            CheckOutcome::TransientFail(_)
        ));
        assert!(matches!(
            classify(&out(1, "error fetching device list: connection refused")),
            CheckOutcome::TransientFail(_)
        ));
    }

    #[test]
    fn clear_cookies_nulls_fields() {
        let dir = std::env::temp_dir().join(format!("authd-alexa-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("alexa_remote.json");
        std::fs::copy("tests/fixtures/alexa_remote_ok.json", &p).unwrap();
        assert!(clear_cookies(&p).unwrap());
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert!(v["cookies"].is_null());
        assert!(v["csrf"].is_null());
        assert_eq!(v["refresh_token"], "Atnr|FIXTURE");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn clear_cookies_empty_file_is_false() {
        let p = std::env::temp_dir().join(format!("authd-alexa-empty-{}.json", rand::random::<u32>()));
        std::fs::write(&p, "").unwrap();
        assert!(!clear_cookies(&p).unwrap());
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn inspect_unconfigured_when_empty() {
        let dir = std::env::temp_dir().join(format!("authd-alexa-i-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("alexa_remote.json"), "").unwrap();
        let a = AlexaAdapter {
            check_cmd: "true".into(),
            remote_path: dir.join("alexa_remote.json"),
            tokens_path: dir.join("tokens.json"),
        };
        let t = a.inspect();
        assert!(!t.configured);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn check_repairs_via_clear_cookies_and_retries() {
        let dir = std::env::temp_dir().join(format!("authd-alexa-repair-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        let remote_path = dir.join("alexa_remote.json");
        std::fs::copy("tests/fixtures/alexa_remote_ok.json", &remote_path).unwrap();

        let counter_path = dir.join("counter");
        let script_path = dir.join("check.sh");
        let script = format!(
            "#!/bin/sh\ncount=$(cat {counter} 2>/dev/null || echo 0)\ncount=$((count + 1))\nprintf '%s' \"$count\" > {counter}\nif [ \"$count\" -eq 1 ]; then\n  echo \"cookies look expired -- re-run 'alexa announce-auth'\" >&2\n  exit 1\nelse\n  exit 0\nfi\n",
            counter = counter_path.display()
        );
        std::fs::write(&script_path, script).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let a = AlexaAdapter {
            check_cmd: script_path.display().to_string(),
            remote_path: remote_path.clone(),
            tokens_path: dir.join("tokens.json"),
        };
        let (outcome, repaired) = a.check();
        assert!(matches!(outcome, CheckOutcome::Pass));
        assert!(repaired);

        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&remote_path).unwrap()).unwrap();
        assert!(v["cookies"].is_null());
        assert!(v["csrf"].is_null());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn inspect_configured_with_fixture() {
        let a = AlexaAdapter {
            check_cmd: "true".into(),
            remote_path: Path::new("tests/fixtures/alexa_remote_ok.json").into(),
            tokens_path: Path::new("tests/fixtures/alexa_tokens.json").into(),
        };
        let t = a.inspect();
        assert!(t.configured);
        let d = t.detail.unwrap();
        assert!(d.contains("cookies set"));
        assert!(!d.contains("FIXTURE"));
    }
}
