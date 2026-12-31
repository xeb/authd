use crate::adapters::nest::{
    classify_probe, parse_env, post_form_status, write_env_var, PostStatus,
};
use crate::adapters::Adapter;
use crate::store::{CheckOutcome, TokenInfo};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Default path for the Spotify `.env` file. Override per client via
/// `env_path` in `config.toml`.
pub fn default_env_path() -> PathBuf {
    crate::adapters::home().join(".config/spotify/.env")
}

pub const TOKEN_URL: &str = "https://accounts.spotify.com/api/token";

pub const REQUIRED_KEYS: [&str; 3] = [
    "SPOTIFY_CLIENT_ID",
    "SPOTIFY_CLIENT_SECRET",
    "SPOTIFY_REFRESH_TOKEN",
];

pub struct SpotifyAdapter {
    pub env_path: PathBuf,
}

fn missing_keys(env: &HashMap<String, String>) -> Vec<&'static str> {
    REQUIRED_KEYS
        .iter()
        .filter(|k| !env.contains_key(**k))
        .copied()
        .collect()
}

/// Decision core of `check()`, HTTP injectable for tests. Liveness probe via
/// the refresh grant; the minted access token is discarded. If the response
/// carries a rotated refresh_token, persist it rather than stranding the stored one.
pub fn check_outcome(env_path: &Path, post: &PostStatus) -> CheckOutcome {
    let env = parse_env(env_path);
    let missing = missing_keys(&env);
    if !missing.is_empty() {
        return CheckOutcome::AuthFail(format!(
            "missing {} — press Re-authorize",
            missing.join(", ")
        ));
    }
    let result = post(
        TOKEN_URL,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", env["SPOTIFY_REFRESH_TOKEN"].as_str()),
            ("client_id", env["SPOTIFY_CLIENT_ID"].as_str()),
            ("client_secret", env["SPOTIFY_CLIENT_SECRET"].as_str()),
        ],
    );
    if let Ok((200, body)) = &result {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
            if let Some(rotated) = v["refresh_token"].as_str() {
                let _ = write_env_var(env_path, "SPOTIFY_REFRESH_TOKEN", rotated);
            }
        }
    }
    classify_probe(&result)
}

impl Adapter for SpotifyAdapter {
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
    use crate::store::CheckOutcome;

    fn tempdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("authd-spotify-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    pub(super) const FULL_ENV: &str = "\
# Spotify creds — fixture, not real
SPOTIFY_CLIENT_ID=fixture-client-id
SPOTIFY_CLIENT_SECRET=fixture-secret
SPOTIFY_REFRESH_TOKEN=AQD-FIXTURE-REFRESH
";

    fn ok200() -> anyhow::Result<(u16, String)> {
        Ok((200, r#"{"access_token":"BQfake","expires_in":3600}"#.into()))
    }

    #[test]
    fn inspect_configured_when_all_keys_present() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, FULL_ENV).unwrap();
        let t = SpotifyAdapter { env_path: p }.inspect();
        assert!(t.configured);
        assert!(!t.detail.unwrap().contains("FIXTURE"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn inspect_unconfigured_names_missing_keys_not_values() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, "SPOTIFY_CLIENT_ID=x\nSPOTIFY_REFRESH_TOKEN=\n").unwrap();
        let t = SpotifyAdapter { env_path: p }.inspect();
        assert!(!t.configured);
        let detail = t.detail.unwrap();
        assert!(detail.contains("SPOTIFY_CLIENT_SECRET"));
        assert!(detail.contains("SPOTIFY_REFRESH_TOKEN"));
        assert!(detail.contains("Re-authorize"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn check_outcome_posts_refresh_grant_to_spotify_token_url() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, FULL_ENV).unwrap();
        let post = |url: &str, form: &[(&str, &str)]| -> anyhow::Result<(u16, String)> {
            assert_eq!(url, TOKEN_URL);
            assert!(form.contains(&("grant_type", "refresh_token")));
            assert!(form.contains(&("refresh_token", "AQD-FIXTURE-REFRESH")));
            assert!(form.contains(&("client_id", "fixture-client-id")));
            assert!(form.contains(&("client_secret", "fixture-secret")));
            ok200()
        };
        assert!(matches!(check_outcome(&p, &post), CheckOutcome::Pass));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn check_outcome_unconfigured_is_authfail_without_probing() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, "SPOTIFY_CLIENT_ID=x\n").unwrap();
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<(u16, String)> {
            panic!("must not probe when creds are missing");
        };
        match check_outcome(&p, &post) {
            CheckOutcome::AuthFail(m) => assert!(m.contains("SPOTIFY_REFRESH_TOKEN")),
            other => panic!("expected AuthFail, got {other:?}"),
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn check_outcome_revoked_token_is_authfail() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, FULL_ENV).unwrap();
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<(u16, String)> {
            Ok((
                400,
                r#"{"error":"invalid_grant","error_description":"Refresh token revoked"}"#.into(),
            ))
        };
        assert!(matches!(check_outcome(&p, &post), CheckOutcome::AuthFail(_)));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn classify_probe_redacts_spotify_token_material_in_body() {
        let leaky: anyhow::Result<(u16, String)> = Ok((
            400,
            r#"{"error":"invalid_grant","error_description":"revoked for AQD-SECRET-REFRESH-VALUE"}"#
                .into(),
        ));
        match classify_probe(&leaky) {
            CheckOutcome::AuthFail(d) => {
                assert!(!d.contains("SECRET"), "leaked: {d}");
                assert!(d.contains("[REDACTED]"));
            }
            other => panic!("expected AuthFail, got {other:?}"),
        }
    }

    #[test]
    fn check_outcome_persists_rotated_refresh_token() {
        let d = tempdir();
        let p = d.join(".env");
        std::fs::write(&p, FULL_ENV).unwrap();
        let post = |_: &str, _: &[(&str, &str)]| -> anyhow::Result<(u16, String)> {
            Ok((200, r#"{"access_token":"BQx","refresh_token":"AQD-ROTATED"}"#.into()))
        };
        assert!(matches!(check_outcome(&p, &post), CheckOutcome::Pass));
        let after = std::fs::read_to_string(&p).unwrap();
        assert!(after.contains("SPOTIFY_REFRESH_TOKEN=AQD-ROTATED"));
        assert!(!after.contains("AQD-FIXTURE-REFRESH"));
        std::fs::remove_dir_all(&d).ok();
    }
}
