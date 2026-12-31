pub mod alexa;
pub mod gmail;
pub mod google_ads;
pub mod nest;
pub mod spotify;

use crate::config::ClientKind;
use crate::registry::Target;
use crate::runner::{run_command, CmdOutput};
use crate::store::{CheckOutcome, TokenInfo};
use std::path::PathBuf;
use std::time::Duration;

pub const CHECK_TIMEOUT: Duration = Duration::from_secs(60);

pub trait Adapter: Send + Sync {
    fn inspect(&self) -> TokenInfo;
    fn check(&self) -> (CheckOutcome, bool);
}

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").expect("HOME not set"))
}

pub fn detail_or_exit(out: &CmdOutput) -> String {
    let s = out.stderr.trim();
    if s.is_empty() {
        match out.exit_code {
            Some(c) => format!("exit code {c}"),
            None => "no exit code".into(),
        }
    } else {
        s.to_string()
    }
}

struct GenericAdapter {
    check_cmd: String,
}

impl Adapter for GenericAdapter {
    fn inspect(&self) -> TokenInfo {
        TokenInfo::default()
    }
    fn check(&self) -> (CheckOutcome, bool) {
        let out = run_command(&self.check_cmd, &[], CHECK_TIMEOUT);
        let oc = if out.timed_out {
            CheckOutcome::TransientFail("check timed out".into())
        } else if out.exit_code == Some(0) {
            CheckOutcome::Pass
        } else {
            CheckOutcome::TransientFail(detail_or_exit(&out))
        };
        (oc, false)
    }
}

pub fn build(t: &Target) -> Box<dyn Adapter> {
    match (t.kind, t.account.as_deref()) {
        (ClientKind::Gmail | ClientKind::Gdoc | ClientKind::Gworkspace, Some(account)) => {
            let dir = t
                .tokens_dir
                .clone()
                .or_else(|| crate::registry::tokens_dir_for(t.kind));
            let token_path = dir.and_then(|d| crate::registry::token_path_in(&d, account));
            match token_path {
                Some(token_path) => Box::new(gmail::GmailAdapter {
                    check_cmd: t.check_cmd.clone(),
                    token_path,
                    creds_path: t
                        .credentials_path
                        .clone()
                        .unwrap_or_else(|| crate::registry::credentials_path_for(t.kind)),
                }),
                // Account failed `is_valid_account` — degrade safely rather than
                // constructing an adapter with an unusable path.
                None => Box::new(GenericAdapter {
                    check_cmd: t.check_cmd.clone(),
                }),
            }
        }
        (ClientKind::Alexa, _) => {
            let state_dir = t
                .state_dir
                .clone()
                .unwrap_or_else(alexa::default_state_dir);
            Box::new(alexa::AlexaAdapter {
                check_cmd: t.check_cmd.clone(),
                remote_path: state_dir.join("alexa_remote.json"),
                tokens_path: state_dir.join("tokens.json"),
            })
        }
        (ClientKind::Nest, _) => Box::new(nest::NestAdapter {
            env_path: t.env_path.clone().unwrap_or_else(nest::default_env_path),
        }),
        (ClientKind::Spotify, _) => Box::new(spotify::SpotifyAdapter {
            env_path: t.env_path.clone().unwrap_or_else(spotify::default_env_path),
        }),
        (ClientKind::GoogleAds, _) => Box::new(google_ads::GoogleAdsAdapter {
            creds_dir: t
                .creds_dir
                .clone()
                .unwrap_or_else(google_ads::default_creds_dir),
        }),
        // Generic, or a multi-account client whose discovery found no account:
        // degrade to a command-only check rather than panicking.
        _ => Box::new(GenericAdapter {
            check_cmd: t.check_cmd.clone(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClientKind;
    use crate::registry::Target;

    fn target(kind: ClientKind, account: Option<&str>) -> Target {
        Target {
            key: "k".into(),
            client: "c".into(),
            account: account.map(str::to_string),
            kind,
            check_cmd: "true".into(),
            check_interval_mins: 1,
            reauth_hint: "h".into(),
            is_default: false,
            tokens_dir: None,
            credentials_path: None,
            cli_config_path: None,
            env_path: None,
            state_dir: None,
            creds_dir: None,
            login_hint: None,
        }
    }

    // Serializes tests that swap $HOME — env vars are process-global, and
    // `adapters::home()` is the only thing in this crate that reads it.
    static HOME_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn gmail_target_builds_adapter_with_per_account_token_path() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = std::env::temp_dir().join(format!("authd-adapters-home-{}", rand::random::<u32>()));
        let tokens_dir = dir.join(".gmail-cli/tokens");
        std::fs::create_dir_all(&tokens_dir).unwrap();
        std::fs::write(
            tokens_dir.join("work@example.com.json"),
            r#"{"access_token":"fake","refresh_token":"fake","expires_at":"2099-01-01T00:00:00Z","email":"work@example.com"}"#,
        )
        .unwrap();

        let old_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", &dir);
        let t = target(ClientKind::Gmail, Some("work@example.com"));
        let a = build(&t);
        let info = a.inspect();
        match old_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        std::fs::remove_dir_all(&dir).ok();

        assert!(info.configured);
    }

    #[test]
    fn gmail_target_respects_custom_tokens_dir_override() {
        let dir = std::env::temp_dir().join(format!("authd-adapters-custom-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("custom@example.com.json"),
            r#"{"access_token":"fake","refresh_token":"fake","expires_at":"2099-01-01T00:00:00Z","email":"custom@example.com"}"#,
        )
        .unwrap();

        let mut t = target(ClientKind::Gmail, Some("custom@example.com"));
        t.tokens_dir = Some(dir.clone());
        let info = build(&t).inspect();
        std::fs::remove_dir_all(&dir).ok();

        assert!(info.configured);
    }

    #[test]
    fn gdoc_target_builds_adapter_with_per_account_token_path() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = std::env::temp_dir().join(format!("authd-adapters-gdoc-{}", rand::random::<u32>()));
        let tokens_dir = dir.join(".gdoc/tokens");
        std::fs::create_dir_all(&tokens_dir).unwrap();
        std::fs::write(
            tokens_dir.join("docs@example.com.json"),
            r#"{"access_token":"fake","refresh_token":"fake","expires_at":"2099-01-01T00:00:00Z","email":"docs@example.com"}"#,
        )
        .unwrap();

        let old_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", &dir);
        let t = target(ClientKind::Gdoc, Some("docs@example.com"));
        let a = build(&t);
        let info = a.inspect();
        match old_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        std::fs::remove_dir_all(&dir).ok();

        assert!(info.configured);
    }

    #[test]
    fn gworkspace_target_builds_adapter_with_per_account_token_path() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = std::env::temp_dir().join(format!("authd-adapters-gws-{}", rand::random::<u32>()));
        let tokens_dir = dir.join(".gworkspace/tokens");
        std::fs::create_dir_all(&tokens_dir).unwrap();
        std::fs::write(
            tokens_dir.join("admin@example.com.json"),
            r#"{"access_token":"fake","refresh_token":"fake","expires_at":"2099-01-01T00:00:00Z","email":"admin@example.com"}"#,
        )
        .unwrap();

        let old_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", &dir);
        let t = target(ClientKind::Gworkspace, Some("admin@example.com"));
        let a = build(&t);
        let info = a.inspect();
        match old_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        std::fs::remove_dir_all(&dir).ok();

        assert!(info.configured);
    }

    #[test]
    fn gmail_target_without_account_falls_back_to_generic() {
        let t = target(ClientKind::Gmail, None);
        let a = build(&t);
        assert!(!a.inspect().configured);
    }

    #[test]
    fn gmail_target_with_unusable_account_falls_back_to_generic_not_panic() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let account = "../../etc/passwd";
        let dir = std::env::temp_dir().join(format!("authd-adapters-home-{}", rand::random::<u32>()));

        let unguarded_path = dir.join(".gmail-cli/tokens").join(format!("{account}.json"));
        std::fs::create_dir_all(unguarded_path.parent().unwrap()).unwrap();
        std::fs::write(
            &unguarded_path,
            r#"{"access_token":"ya29.FAKE","refresh_token":"1//FAKE-REFRESH","expires_at":"2099-01-01T00:00:00Z","email":"unusable@example.com"}"#,
        )
        .unwrap();

        let old_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", &dir);
        let t = target(ClientKind::Gmail, Some(account));
        let a = build(&t);
        let info = a.inspect();
        match old_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }
        std::fs::remove_dir_all(&dir).ok();

        assert!(!info.configured);
    }

    #[test]
    fn generic_target_builds_without_account() {
        let a = build(&target(ClientKind::Generic, None));
        assert!(matches!(a.check().0, CheckOutcome::Pass));
    }

    #[test]
    fn nest_target_builds_adapter_bound_to_default_and_custom_env_path() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = std::env::temp_dir().join(format!("authd-adapters-nest-{}", rand::random::<u32>()));
        let env_dir = dir.join(".config/nest-sdm");
        std::fs::create_dir_all(&env_dir).unwrap();
        std::fs::write(
            env_dir.join(".env"),
            "SDM_CLIENT_ID=cid\nSDM_CLIENT_SECRET=sec\nSDM_PROJECT_ID=pid\nSDM_REFRESH_TOKEN=1//FAKE\n",
        )
        .unwrap();

        let old_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", &dir);
        let a = build(&target(ClientKind::Nest, None));
        let info = a.inspect();
        match old_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }

        assert!(info.configured);
        assert!(!info.detail.unwrap_or_default().contains("FAKE"));

        let custom_env = dir.join("custom-nest.env");
        std::fs::write(
            &custom_env,
            "SDM_CLIENT_ID=cid\nSDM_CLIENT_SECRET=sec\nSDM_PROJECT_ID=pid\nSDM_REFRESH_TOKEN=1//FAKE\n",
        )
        .unwrap();
        let mut t = target(ClientKind::Nest, None);
        t.env_path = Some(custom_env);
        assert!(build(&t).inspect().configured);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn spotify_target_builds_adapter_bound_to_default_and_custom_env_path() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = std::env::temp_dir().join(format!("authd-adapters-spotify-{}", rand::random::<u32>()));
        let env_dir = dir.join(".config/spotify");
        std::fs::create_dir_all(&env_dir).unwrap();
        std::fs::write(
            env_dir.join(".env"),
            "SPOTIFY_CLIENT_ID=cid\nSPOTIFY_CLIENT_SECRET=sec\nSPOTIFY_REFRESH_TOKEN=AQD-FAKE\n",
        )
        .unwrap();

        let old_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", &dir);
        let a = build(&target(ClientKind::Spotify, None));
        let info = a.inspect();
        match old_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }

        assert!(info.configured);
        assert!(!info.detail.unwrap_or_default().contains("FAKE"));

        let custom_env = dir.join("custom-spotify.env");
        std::fs::write(
            &custom_env,
            "SPOTIFY_CLIENT_ID=cid\nSPOTIFY_CLIENT_SECRET=sec\nSPOTIFY_REFRESH_TOKEN=AQD-FAKE\n",
        )
        .unwrap();
        let mut t = target(ClientKind::Spotify, None);
        t.env_path = Some(custom_env);
        assert!(build(&t).inspect().configured);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn google_ads_target_builds_adapter_bound_to_default_and_custom_creds_dir() {
        let _guard = HOME_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let dir = std::env::temp_dir().join(format!("authd-adapters-gads-{}", rand::random::<u32>()));
        let creds_dir = dir.join(".config/authd/credentials");
        std::fs::create_dir_all(&creds_dir).unwrap();
        std::fs::write(creds_dir.join(google_ads::CLIENT_CRED_NAME), b"sealed-client").unwrap();
        std::fs::write(creds_dir.join(google_ads::REFRESH_CRED_NAME), b"sealed-refresh").unwrap();

        let old_home = std::env::var("HOME").ok();
        std::env::set_var("HOME", &dir);
        let a = build(&target(ClientKind::GoogleAds, None));
        let info = a.inspect();
        match old_home {
            Some(h) => std::env::set_var("HOME", h),
            None => std::env::remove_var("HOME"),
        }

        assert!(info.configured);
        assert!(info.detail.unwrap_or_default().contains("TPM2"));

        let mut t = target(ClientKind::GoogleAds, None);
        t.creds_dir = Some(creds_dir);
        assert!(build(&t).inspect().configured);

        std::fs::remove_dir_all(&dir).ok();
    }
}
