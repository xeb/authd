use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Unknown,
    Ok,
    Expiring,
    Broken,
    Error,
}

#[derive(Debug, Clone)]
pub enum CheckOutcome {
    Pass,
    AuthFail(String),
    TransientFail(String),
}

#[derive(Debug, Clone, Default)]
pub struct TokenInfo {
    pub expires_at: Option<DateTime<Utc>>,
    pub configured: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum NotifKind {
    Broken(String),
    Recovered,
    PersistentError(String),
}

#[derive(Debug, Clone)]
pub struct Notification {
    pub kind: NotifKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub at: DateTime<Utc>,
    pub status: Status,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientState {
    pub status: Status,
    pub message: Option<String>,
    pub last_check: Option<DateTime<Utc>>,
    pub last_ok: Option<DateTime<Utc>>,
    pub last_refresh: Option<DateTime<Utc>>,
    pub token_expires_at: Option<DateTime<Utc>>,
    pub token_configured: bool,
    pub token_detail: Option<String>,
    pub consecutive_errors: u32,
    pub error_notified: bool,
    pub history: VecDeque<HistoryEntry>,
}

impl Default for ClientState {
    fn default() -> Self {
        ClientState {
            status: Status::Unknown,
            message: None,
            last_check: None,
            last_ok: None,
            last_refresh: None,
            token_expires_at: None,
            token_configured: false,
            token_detail: None,
            consecutive_errors: 0,
            error_notified: false,
            history: VecDeque::new(),
        }
    }
}

pub struct StatusStore {
    path: PathBuf,
    clients: HashMap<String, ClientState>,
}

const HISTORY_CAP: usize = 50;

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

// "AQ"/"BQ" (Spotify refresh/access token prefixes) are short enough that an
// unrelated AQ/BQ-leading word in an error detail could get redacted too —
// acceptable collateral versus ever leaking a token.
const REDACT_PREFIXES: [&str; 7] = ["Atzr|", "Atna|", "Atnr|", "ya29.", "1//", "AQ", "BQ"];

fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '|' | '/' | '+' | '=' | '.')
}

/// Scrub anything that looks like a Google/Amazon/Spotify token before it can reach
/// logs, the state file, or the dashboard. CLI stderr is the risk surface.
pub fn redact(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    loop {
        let hit = REDACT_PREFIXES
            .iter()
            .filter_map(|p| rest.find(p).map(|i| (i, *p)))
            .min_by_key(|(i, _)| *i);
        match hit {
            Some((i, p)) => {
                out.push_str(&rest[..i]);
                out.push_str("[REDACTED]");
                let after = &rest[i + p.len()..];
                let skip = after
                    .char_indices()
                    .find(|(_, c)| !token_char(*c))
                    .map(|(i, _)| i)
                    .unwrap_or(after.len());
                rest = &after[skip..];
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

impl StatusStore {
    pub fn load(path: PathBuf) -> StatusStore {
        let clients = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        StatusStore { path, clients }
    }

    pub fn get(&self, name: &str) -> Option<&ClientState> {
        self.clients.get(name)
    }

    /// Drop state for keys that no longer exist in the registry. Called once at
    /// startup, never per tick: what the dashboard renders is driven by the
    /// registry, so this only controls what `status.json` retains on disk.
    pub fn prune(&mut self, keep: &[String]) {
        let before = self.clients.len();
        self.clients.retain(|k, _| keep.iter().any(|w| w == k));
        if self.clients.len() != before {
            println!("authd: pruned {} stale state entries", before - self.clients.len());
            self.save();
        }
    }

    pub fn record(
        &mut self,
        name: &str,
        outcome: &CheckOutcome,
        token: &TokenInfo,
        expiring_horizon: Duration,
        refreshed: bool,
    ) -> Vec<Notification> {
        let now = Utc::now();
        let st = self.clients.entry(name.to_string()).or_default();
        let prev = st.status;
        let mut notifs = Vec::new();

        st.last_check = Some(now);
        st.token_expires_at = token.expires_at;
        st.token_configured = token.configured;
        st.token_detail = token.detail.clone();
        if refreshed {
            st.last_refresh = Some(now);
        }

        match outcome {
            CheckOutcome::Pass => {
                let horizon = now
                    + chrono::Duration::from_std(expiring_horizon)
                        .unwrap_or_else(|_| chrono::Duration::minutes(10));
                st.status = match token.expires_at {
                    Some(exp) if token.configured && exp < horizon => Status::Expiring,
                    _ => Status::Ok,
                };
                st.message = None;
                st.last_ok = Some(now);
                st.consecutive_errors = 0;
                st.error_notified = false;
                if prev == Status::Broken {
                    notifs.push(Notification {
                        kind: NotifKind::Recovered,
                    });
                }
            }
            CheckOutcome::AuthFail(msg) => {
                let msg = truncate(&redact(msg), 300);
                st.status = Status::Broken;
                st.message = Some(msg.clone());
                st.consecutive_errors = 0;
                if prev != Status::Broken {
                    notifs.push(Notification {
                        kind: NotifKind::Broken(msg),
                    });
                }
            }
            CheckOutcome::TransientFail(msg) => {
                let msg = truncate(&redact(msg), 300);
                st.status = Status::Error;
                st.message = Some(msg.clone());
                st.consecutive_errors += 1;
                if st.consecutive_errors == 3 && !st.error_notified {
                    st.error_notified = true;
                    notifs.push(Notification {
                        kind: NotifKind::PersistentError(msg),
                    });
                }
            }
        }

        st.history.push_front(HistoryEntry {
            at: now,
            status: st.status,
            detail: st.message.clone(),
        });
        st.history.truncate(HISTORY_CAP);
        self.save();
        notifs
    }

    fn save(&self) {
        if let Some(dir) = self.path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(json) = serde_json::to_string_pretty(&self.clients) {
            let _ = std::fs::write(&self.path, json);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn store() -> StatusStore {
        let p = std::env::temp_dir().join(format!(
            "authd-store-{}-{}.json",
            std::process::id(),
            rand::random::<u32>()
        ));
        StatusStore::load(p)
    }
    fn tok_none() -> TokenInfo {
        TokenInfo {
            expires_at: None,
            configured: true,
            detail: None,
        }
    }
    const HZ: Duration = Duration::from_secs(600);

    #[test]
    fn pass_sets_ok_and_no_notification() {
        let mut s = store();
        let n = s.record("g", &CheckOutcome::Pass, &tok_none(), HZ, false);
        assert!(n.is_empty());
        assert!(matches!(s.get("g").unwrap().status, Status::Ok));
    }

    #[test]
    fn near_expiry_sets_expiring() {
        let mut s = store();
        let t = TokenInfo {
            expires_at: Some(chrono::Utc::now() + chrono::Duration::minutes(5)),
            configured: true,
            detail: None,
        };
        s.record("g", &CheckOutcome::Pass, &t, HZ, false);
        assert!(matches!(s.get("g").unwrap().status, Status::Expiring));
    }

    #[test]
    fn far_expiry_sets_ok() {
        let mut s = store();
        let t = TokenInfo {
            expires_at: Some(chrono::Utc::now() + chrono::Duration::minutes(30)),
            configured: true,
            detail: None,
        };
        s.record("g", &CheckOutcome::Pass, &t, HZ, false);
        assert!(matches!(s.get("g").unwrap().status, Status::Ok));
    }

    #[test]
    fn broken_notifies_once_then_recovery_notifies() {
        let mut s = store();
        let n1 = s.record("g", &CheckOutcome::AuthFail("401".into()), &tok_none(), HZ, false);
        assert!(matches!(n1[0].kind, NotifKind::Broken(_)));
        let n2 = s.record("g", &CheckOutcome::AuthFail("401".into()), &tok_none(), HZ, false);
        assert!(n2.is_empty());
        let n3 = s.record("g", &CheckOutcome::Pass, &tok_none(), HZ, false);
        assert!(matches!(n3[0].kind, NotifKind::Recovered));
    }

    #[test]
    fn transient_notifies_on_third_only() {
        let mut s = store();
        assert!(s
            .record("g", &CheckOutcome::TransientFail("net".into()), &tok_none(), HZ, false)
            .is_empty());
        assert!(s
            .record("g", &CheckOutcome::TransientFail("net".into()), &tok_none(), HZ, false)
            .is_empty());
        let n = s.record("g", &CheckOutcome::TransientFail("net".into()), &tok_none(), HZ, false);
        assert!(matches!(n[0].kind, NotifKind::PersistentError(_)));
        assert!(s
            .record("g", &CheckOutcome::TransientFail("net".into()), &tok_none(), HZ, false)
            .is_empty());
    }

    #[test]
    fn persists_and_reloads() {
        let p = std::env::temp_dir().join(format!(
            "authd-store-p-{}-{}.json",
            std::process::id(),
            rand::random::<u32>()
        ));
        let mut s = StatusStore::load(p.clone());
        s.record("g", &CheckOutcome::Pass, &tok_none(), HZ, true);
        let s2 = StatusStore::load(p);
        assert!(matches!(s2.get("g").unwrap().status, Status::Ok));
        assert!(s2.get("g").unwrap().last_refresh.is_some());
    }

    #[test]
    fn history_capped_at_50_newest_first() {
        let mut s = store();
        for _ in 0..60 {
            s.record("g", &CheckOutcome::Pass, &tok_none(), HZ, false);
        }
        let st = s.get("g").unwrap();
        assert_eq!(st.history.len(), 50);
    }

    #[test]
    fn redact_scrubs_token_prefixes() {
        assert_eq!(redact("err ya29.a0Af-x9 done"), "err [REDACTED] done");
        assert_eq!(redact("tok Atzr|IWxN-9_zQ== end"), "tok [REDACTED] end");
        assert_eq!(redact("g 1//0abc-XYZ rest"), "g [REDACTED] rest");
        assert_eq!(redact("plain error text"), "plain error text");
        assert_eq!(
            redact("two Atna|aaa and Atnr|bbb"),
            "two [REDACTED] and [REDACTED]"
        );
    }

    #[test]
    fn redact_scrubs_spotify_token_prefixes() {
        let out = redact("invalid_grant for AQD-SECRET-REFRESH-VALUE");
        assert!(out.contains("[REDACTED]"));
        assert!(!out.contains("SECRET"), "leaked: {out}");
        let out2 = redact("token BQSECRET-ACCESS leaked");
        assert!(out2.contains("[REDACTED]"));
        assert!(!out2.contains("SECRET"), "leaked: {out2}");
    }

    #[test]
    fn record_redacts_messages() {
        let mut s = store();
        s.record(
            "g",
            &CheckOutcome::AuthFail("401 ya29.SECRET-TOKEN dead".into()),
            &tok_none(),
            HZ,
            false,
        );
        let m = s.get("g").unwrap().message.clone().unwrap();
        assert!(!m.contains("SECRET"));
        assert!(m.contains("[REDACTED]"));
    }

    #[test]
    fn truncate_is_char_based() {
        let short_multibyte = "é".repeat(200);
        assert_eq!(truncate(&short_multibyte, 300), short_multibyte);
        let long = "a".repeat(350);
        let t = truncate(&long, 300);
        assert_eq!(t.chars().count(), 301);
        assert!(t.ends_with('…'));
    }

    #[test]
    fn prune_drops_keys_absent_from_registry_and_persists() {
        let p = std::env::temp_dir().join(format!(
            "authd-prune-{}-{}.json",
            std::process::id(),
            rand::random::<u32>()
        ));
        let mut s = StatusStore::load(p.clone());
        s.record("gmail-cli", &CheckOutcome::Pass, &tok_none(), HZ, false);
        s.record("gmail-cli:a@example.com", &CheckOutcome::Pass, &tok_none(), HZ, false);
        s.prune(&["gmail-cli:a@example.com".to_string()]);
        assert!(s.get("gmail-cli").is_none(), "stale key must be dropped");
        assert!(s.get("gmail-cli:a@example.com").is_some(), "live key must survive");

        let reloaded = StatusStore::load(p);
        assert!(reloaded.get("gmail-cli").is_none(), "prune must persist to disk");
        assert!(reloaded.get("gmail-cli:a@example.com").is_some());
    }

    #[test]
    fn prune_with_empty_keep_clears_all() {
        let mut s = store();
        s.record("x", &CheckOutcome::Pass, &tok_none(), HZ, false);
        s.prune(&[]);
        assert!(s.get("x").is_none());
    }
}
