use crate::adapters::gmail::{Credentials, InstalledCredentials, TOKEN_URL};
use crate::adapters::nest::{classify_probe, post_form_status, PostStatus};
use crate::adapters::Adapter;
use crate::store::{CheckOutcome, TokenInfo};
use anyhow::Context;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const CLIENT_CRED_NAME: &str = "google-ads-oauth-client.cred";
pub const REFRESH_CRED_NAME: &str = "google-ads-oauth-refresh-token.cred";

/// Default directory for TPM2-sealed `systemd-creds` files. Override per
/// client via `creds_dir` in `config.toml`.
pub fn default_creds_dir() -> PathBuf {
    crate::adapters::home().join(".config/authd/credentials")
}

pub struct GoogleAdsAdapter {
    pub creds_dir: PathBuf,
}

fn missing_files(creds_dir: &Path) -> Vec<&'static str> {
    [CLIENT_CRED_NAME, REFRESH_CRED_NAME]
        .into_iter()
        .filter(|name| !creds_dir.join(name).is_file())
        .collect()
}

pub fn parse_client_creds(raw: &str) -> anyhow::Result<InstalledCredentials> {
    let creds: Credentials =
        serde_json::from_str(raw).context("parsing Google Ads OAuth client JSON")?;
    if creds.installed.client_id.trim().is_empty()
        || creds.installed.client_secret.trim().is_empty()
    {
        anyhow::bail!("Google Ads OAuth client missing client_id or client_secret");
    }
    Ok(creds.installed)
}

/// Decrypt a TPM2-sealed credential in-process via `sudo systemd-creds decrypt`.
/// Never prints or persists the decrypted value.
pub fn decrypt_sealed_cred(creds_dir: &Path, name: &str) -> anyhow::Result<String> {
    let path = creds_dir.join(name);
    let out = Command::new("sudo")
        .arg("systemd-creds")
        .arg("decrypt")
        .arg(format!("--name={name}"))
        .arg(&path)
        .arg("-")
        .output()
        .with_context(|| format!("running systemd-creds decrypt for {name}"))?;
    if !out.status.success() {
        let stderr = crate::store::redact(&String::from_utf8_lossy(&out.stderr));
        anyhow::bail!("systemd-creds decrypt {name} failed: {}", stderr.trim());
    }
    Ok(String::from_utf8(out.stdout)
        .with_context(|| format!("non-UTF8 credential {name}"))?
        .trim()
        .to_string())
}

/// Seal a plaintext secret directly into TPM2 via `sudo systemd-creds encrypt - -`,
/// writing the ciphertext atomically as mode 0600 owned by the running user.
/// Plaintext is supplied only via stdin — never command arguments or temp files.
pub fn seal_cred(creds_dir: &Path, name: &str, plaintext: &str) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut child = Command::new("sudo")
        .arg("systemd-creds")
        .arg("encrypt")
        .arg("--with-key=tpm2")
        .arg(format!("--name={name}"))
        .arg("-")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning systemd-creds encrypt for {name}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(plaintext.as_bytes())
            .with_context(|| format!("writing stdin for systemd-creds encrypt {name}"))?;
    }
    let out = child
        .wait_with_output()
        .with_context(|| format!("waiting for systemd-creds encrypt {name}"))?;
    if !out.status.success() {
        let stderr = crate::store::redact(&String::from_utf8_lossy(&out.stderr));
        anyhow::bail!("systemd-creds encrypt {name} failed: {}", stderr.trim());
    }
    if out.stdout.is_empty() {
        anyhow::bail!("systemd-creds encrypt {name} produced empty output");
    }

    std::fs::create_dir_all(creds_dir)?;
    let dest = creds_dir.join(name);
    let mut tmp_name = dest.as_os_str().to_os_string();
    tmp_name.push(format!(".{}.{:x}.tmp", std::process::id(), rand::random::<u32>()));
    let tmp_path = PathBuf::from(tmp_name);
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(&out.stdout)?;
    }
    std::fs::rename(&tmp_path, &dest)?;
    Ok(())
}

pub fn load_client_creds(creds_dir: &Path) -> anyhow::Result<InstalledCredentials> {
    let raw = decrypt_sealed_cred(creds_dir, CLIENT_CRED_NAME)?;
    parse_client_creds(&raw)
}

pub fn seal_refresh_token(creds_dir: &Path, refresh_token: &str) -> anyhow::Result<()> {
    seal_cred(creds_dir, REFRESH_CRED_NAME, refresh_token)
}

pub fn check_outcome(
    creds_dir: &Path,
    decrypt: &dyn Fn(&Path, &str) -> anyhow::Result<String>,
    seal: &dyn Fn(&Path, &str, &str) -> anyhow::Result<()>,
    post: &PostStatus,
) -> CheckOutcome {
    let missing = missing_files(creds_dir);
    if !missing.is_empty() {
        return CheckOutcome::AuthFail(format!(
            "missing {} — press Re-authorize",
            missing.join(", ")
        ));
    }
    let client = match decrypt(creds_dir, CLIENT_CRED_NAME).and_then(|raw| parse_client_creds(&raw))
    {
        Ok(c) => c,
        Err(e) => return CheckOutcome::TransientFail(crate::store::redact(&format!("{e:#}"))),
    };
    let refresh = match decrypt(creds_dir, REFRESH_CRED_NAME) {
        Ok(r) if !r.trim().is_empty() => r.trim().to_string(),
        Ok(_) => return CheckOutcome::AuthFail("empty refresh token — press Re-authorize".into()),
        Err(e) => return CheckOutcome::TransientFail(crate::store::redact(&format!("{e:#}"))),
    };
    let result = post(
        TOKEN_URL,
        &[
            ("client_id", client.client_id.as_str()),
            ("client_secret", client.client_secret.as_str()),
            ("refresh_token", refresh.as_str()),
            ("grant_type", "refresh_token"),
        ],
    );
    if let Ok((200, body)) = &result {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
            if let Some(rotated) = v["refresh_token"].as_str() {
                if !rotated.is_empty() {
                    let _ = seal(creds_dir, REFRESH_CRED_NAME, rotated);
                }
            }
        }
    }
    classify_probe(&result)
}

impl Adapter for GoogleAdsAdapter {
    fn inspect(&self) -> TokenInfo {
        let missing = missing_files(&self.creds_dir);
        if missing.is_empty() {
            TokenInfo {
                expires_at: None,
                configured: true,
                detail: Some("TPM2-sealed refresh token present (systemd-creds)".into()),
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
        (
            check_outcome(
                &self.creds_dir,
                &decrypt_sealed_cred,
                &seal_cred,
                &post_form_status,
            ),
            false,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn tempdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("authd-gads-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn plant_cred_files(dir: &Path) {
        std::fs::write(dir.join(CLIENT_CRED_NAME), b"sealed-client").unwrap();
        std::fs::write(dir.join(REFRESH_CRED_NAME), b"sealed-refresh").unwrap();
    }

    const WEB_CLIENT_JSON: &str =
        r#"{"web":{"client_id":"cid.apps.googleusercontent.com","client_secret":"GOCSPX-FAKE"}}"#;
    const INSTALLED_CLIENT_JSON: &str =
        r#"{"installed":{"client_id":"cid2.apps.googleusercontent.com","client_secret":"GOCSPX-FAKE2"}}"#;

    #[test]
    fn parse_client_creds_accepts_web_and_installed_shapes() {
        let w = parse_client_creds(WEB_CLIENT_JSON).unwrap();
        assert_eq!(w.client_id, "cid.apps.googleusercontent.com");
        let i = parse_client_creds(INSTALLED_CLIENT_JSON).unwrap();
        assert_eq!(i.client_id, "cid2.apps.googleusercontent.com");
        assert!(parse_client_creds(r#"{"web":{"client_id":"","client_secret":"x"}}"#).is_err());
    }

    #[test]
    fn inspect_configured_when_both_cred_files_present() {
        let d = tempdir();
        plant_cred_files(&d);
        let t = GoogleAdsAdapter { creds_dir: d.clone() }.inspect();
        assert!(t.configured);
        assert_eq!(t.expires_at, None);
        assert!(t.detail.unwrap().contains("TPM2"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn inspect_unconfigured_names_missing_files() {
        let d = tempdir();
        std::fs::write(d.join(CLIENT_CRED_NAME), b"sealed").unwrap();
        let t = GoogleAdsAdapter { creds_dir: d.clone() }.inspect();
        assert!(!t.configured);
        let detail = t.detail.unwrap();
        assert!(detail.contains(REFRESH_CRED_NAME));
        assert!(!detail.contains(CLIENT_CRED_NAME));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn check_outcome_posts_refresh_grant_with_decrypted_creds() {
        let d = tempdir();
        plant_cred_files(&d);
        let decrypt = |_: &Path, name: &str| -> anyhow::Result<String> {
            match name {
                CLIENT_CRED_NAME => Ok(WEB_CLIENT_JSON.into()),
                REFRESH_CRED_NAME => Ok("1//FAKE-REFRESH".into()),
                _ => anyhow::bail!("unexpected {name}"),
            }
        };
        let seal = |_: &Path, _: &str, _: &str| -> anyhow::Result<()> {
            panic!("should not seal when no rotated refresh_token returned");
        };
        let post = |url: &str, form: &[(&str, &str)]| -> anyhow::Result<(u16, String)> {
            assert_eq!(url, TOKEN_URL);
            assert!(form.contains(&("grant_type", "refresh_token")));
            assert!(form.contains(&("refresh_token", "1//FAKE-REFRESH")));
            assert!(form.contains(&("client_id", "cid.apps.googleusercontent.com")));
            assert!(form.contains(&("client_secret", "GOCSPX-FAKE")));
            Ok((200, r#"{"access_token":"ya29.FAKE","expires_in":3599}"#.into()))
        };
        assert!(matches!(
            check_outcome(&d, &decrypt, &seal, &post),
            CheckOutcome::Pass
        ));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn check_outcome_invalid_grant_is_authfail_and_redacted() {
        let d = tempdir();
        plant_cred_files(&d);
        let decrypt = |_: &Path, name: &str| -> anyhow::Result<String> {
            match name {
                CLIENT_CRED_NAME => Ok(WEB_CLIENT_JSON.into()),
                REFRESH_CRED_NAME => Ok("1//DEAD".into()),
                _ => anyhow::bail!("unexpected {name}"),
            }
        };
        let seal = |_: &Path, _: &str, _: &str| Ok(());
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<(u16, String)> {
            Ok((
                400,
                r#"{"error":"invalid_grant","error_description":"Token 1//SECRET expired."}"#
                    .into(),
            ))
        };
        match check_outcome(&d, &decrypt, &seal, &post) {
            CheckOutcome::AuthFail(msg) => {
                assert!(msg.contains("invalid_grant"));
                assert!(!msg.contains("SECRET"), "leaked: {msg}");
                assert!(msg.contains("[REDACTED]"));
            }
            other => panic!("expected AuthFail, got {other:?}"),
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn check_outcome_missing_files_is_authfail_without_decrypting_or_probing() {
        let d = tempdir();
        let decrypt = |_: &Path, _: &str| -> anyhow::Result<String> {
            panic!("must not decrypt when cred files are missing");
        };
        let seal = |_: &Path, _: &str, _: &str| Ok(());
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<(u16, String)> {
            panic!("must not probe when cred files are missing");
        };
        match check_outcome(&d, &decrypt, &seal, &post) {
            CheckOutcome::AuthFail(m) => assert!(m.contains(REFRESH_CRED_NAME)),
            other => panic!("expected AuthFail, got {other:?}"),
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn check_outcome_persists_rotated_refresh_token() {
        let d = tempdir();
        plant_cred_files(&d);
        let decrypt = |_: &Path, name: &str| -> anyhow::Result<String> {
            match name {
                CLIENT_CRED_NAME => Ok(WEB_CLIENT_JSON.into()),
                REFRESH_CRED_NAME => Ok("1//OLD".into()),
                _ => anyhow::bail!("unexpected {name}"),
            }
        };
        let sealed = RefCell::new(None::<String>);
        let seal = |_: &Path, name: &str, val: &str| -> anyhow::Result<()> {
            assert_eq!(name, REFRESH_CRED_NAME);
            *sealed.borrow_mut() = Some(val.to_string());
            Ok(())
        };
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<(u16, String)> {
            Ok((
                200,
                r#"{"access_token":"ya29.X","refresh_token":"1//ROTATED"}"#.into(),
            ))
        };
        assert!(matches!(
            check_outcome(&d, &decrypt, &seal, &post),
            CheckOutcome::Pass
        ));
        assert_eq!(sealed.borrow().as_deref(), Some("1//ROTATED"));
        std::fs::remove_dir_all(&d).ok();
    }
}
