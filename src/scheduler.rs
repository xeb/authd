use crate::adapters;
use crate::config::Config;
use crate::notify;
use crate::registry;
use crate::store::{NotifKind, Status, StatusStore};
use anyhow::Context;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Shared {
    pub cfg: Config,
    pub store: Mutex<StatusStore>,
    pub in_flight: Mutex<HashSet<String>>,
}

pub const EXPIRING_HORIZON: Duration = Duration::from_secs(600);

/// Removes `key` from `in_flight` on drop, so a check that panics (or hits an
/// early return) never leaves the target permanently stuck as "in flight".
struct InFlightGuard<'a> {
    in_flight: &'a Mutex<HashSet<String>>,
    key: String,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut g = self.in_flight.lock().unwrap_or_else(|p| p.into_inner());
        g.remove(&self.key);
    }
}

pub fn check_target_blocking(shared: &Shared, key: &str) -> anyhow::Result<Status> {
    let targets = registry::expand(&shared.cfg);
    let target = targets
        .iter()
        .find(|t| t.key == key)
        .with_context(|| format!("unknown target '{key}'"))?
        .clone();

    // Coalesce concurrent checks of the same target: if one is already running,
    // don't kick off a second (e.g. duplicate refresh_stored_token writes racing
    // each other) — just report the currently stored status.
    {
        let mut in_flight = shared.in_flight.lock().unwrap_or_else(|p| p.into_inner());
        if in_flight.contains(key) {
            let store = shared.store.lock().unwrap_or_else(|p| p.into_inner());
            return Ok(store.get(key).map(|s| s.status).unwrap_or(Status::Unknown));
        }
        in_flight.insert(key.to_string());
    }
    let _guard = InFlightGuard {
        in_flight: &shared.in_flight,
        key: key.to_string(),
    };

    let adapter = adapters::build(&target);
    let (outcome, refreshed) = adapter.check();
    let token = adapter.inspect();
    let (prev, status, detail, notifs) = {
        let mut store = shared.store.lock().unwrap_or_else(|p| p.into_inner());
        let prev = store.get(key).map(|s| s.status);
        let notifs = store.record(key, &outcome, &token, EXPIRING_HORIZON, refreshed);
        let st = store.get(key).unwrap();
        (prev, st.status, st.message.clone(), notifs)
    };
    println!(
        "authd: check[{key}] {} -> {status:?} refreshed={refreshed}{}",
        prev.map(|p| format!("{p:?}")).unwrap_or_else(|| "New".into()),
        detail.map(|d| format!(" — {d}")).unwrap_or_default()
    );
    let account = target.account.clone().unwrap_or_default();
    for n in notifs {
        let (status_str, hint) = match &n.kind {
            NotifKind::Broken(_) => ("BROKEN", target.reauth_hint.as_str()),
            NotifKind::Recovered => ("RECOVERED", "back to normal"),
            NotifKind::PersistentError(_) => ("ERROR", target.reauth_hint.as_str()),
        };
        notify::send(&shared.cfg.notify.cmd, &target.client, &account, status_str, hint);
    }
    Ok(status)
}

pub async fn run(shared: Arc<Shared>) {
    let mut handles = Vec::new();
    for (i, c) in shared.cfg.client.iter().enumerate() {
        let client = c.name.clone();
        let interval = Duration::from_secs(c.check_interval_mins * 60);
        let sh = shared.clone();
        handles.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(i as u64 * 5)).await;
            loop {
                // Re-expand every tick: a newly logged-in account gets picked
                // up automatically without restarting the daemon.
                let keys: Vec<String> = registry::expand(&sh.cfg)
                    .into_iter()
                    .filter(|t| t.client == client)
                    .map(|t| t.key)
                    .collect();
                let mut any_expiring = false;
                for key in keys {
                    let sh2 = sh.clone();
                    let k2 = key.clone();
                    match tokio::task::spawn_blocking(move || check_target_blocking(&sh2, &k2)).await {
                        Ok(Ok(Status::Expiring)) => any_expiring = true,
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => eprintln!("authd: {key} check error: {e:#}"),
                        Err(e) => eprintln!("authd: {key} join error: {e}"),
                    }
                }
                let sleep_for = if any_expiring {
                    interval.min(Duration::from_secs(60))
                } else {
                    interval
                };
                tokio::time::sleep(sleep_for).await;
            }
        }));
    }
    for h in handles {
        let _ = h.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClientConfig, ClientKind, Config, NotifyConfig, ServerConfig};
    use crate::store::{Status, StatusStore};

    fn cfg(check_cmd: &str) -> Config {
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
            client: vec![ClientConfig {
                name: "fake".into(),
                kind: ClientKind::Generic,
                check_cmd: check_cmd.into(),
                check_interval_mins: 1,
                reauth_hint: "h".into(),
                env_path: None,
                tokens_dir: None,
                credentials_path: None,
                cli_config_path: None,
                state_dir: None,
                creds_dir: None,
                login_hint: None,
            }],
        }
    }

    fn shared(check_cmd: &str) -> Shared {
        let p = std::env::temp_dir().join(format!("authd-sched-{}.json", rand::random::<u32>()));
        Shared {
            cfg: cfg(check_cmd),
            store: std::sync::Mutex::new(StatusStore::load(p)),
            in_flight: std::sync::Mutex::new(std::collections::HashSet::new()),
        }
    }

    #[test]
    fn check_pass_records_ok() {
        let sh = shared("true");
        assert!(matches!(check_target_blocking(&sh, "fake").unwrap(), Status::Ok));
    }

    #[test]
    fn check_fail_records_error() {
        let sh = shared("false");
        assert!(matches!(check_target_blocking(&sh, "fake").unwrap(), Status::Error));
    }

    #[test]
    fn unknown_target_errors() {
        let sh = shared("true");
        assert!(check_target_blocking(&sh, "nope").is_err());
    }

    #[test]
    fn concurrent_checks_of_same_target_coalesce() {
        let sh = Arc::new(shared("sleep 1"));
        let a = sh.clone();
        let b = sh.clone();
        let t1 = std::thread::spawn(move || check_target_blocking(&a, "fake"));
        std::thread::sleep(Duration::from_millis(200));
        let t2 = std::thread::spawn(move || check_target_blocking(&b, "fake"));
        assert!(t1.join().unwrap().is_ok());
        assert!(t2.join().unwrap().is_ok());
        let store = sh.store.lock().unwrap();
        assert_eq!(store.get("fake").unwrap().history.len(), 1);
    }
}
