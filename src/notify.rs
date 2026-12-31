use crate::runner::run_command;
use std::time::Duration;

pub fn send(notify_cmd: &str, client: &str, account: &str, status: &str, hint: &str) {
    if notify_cmd.trim().is_empty() {
        return;
    }
    let label = if account.is_empty() {
        client.to_string()
    } else {
        format!("{client} ({account})")
    };
    let envs = vec![
        ("CLIENT".to_string(), client.to_string()),
        ("ACCOUNT".to_string(), account.to_string()),
        ("STATUS".to_string(), status.to_string()),
        ("HINT".to_string(), hint.to_string()),
    ];
    let out = run_command(notify_cmd, &envs, Duration::from_secs(30));
    if out.timed_out || out.exit_code != Some(0) {
        eprintln!(
            "authd: notify failed for {label} ({status}): {}",
            out.stderr.trim()
        );
    } else {
        println!("authd: notified {label} {status}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_client_account_status_and_hint_to_the_hook() {
        let out = std::env::temp_dir().join(format!("authd-notif-{}.txt", rand::random::<u32>()));
        let cmd = format!(
            "printf '%s|%s|%s|%s' \"$CLIENT\" \"$ACCOUNT\" \"$STATUS\" \"$HINT\" > {}",
            out.display()
        );
        send(&cmd, "gmail-cli", "work@example.com", "BROKEN", "re-auth me");
        let got = std::fs::read_to_string(&out).unwrap();
        assert_eq!(got, "gmail-cli|work@example.com|BROKEN|re-auth me");
        std::fs::remove_file(&out).ok();
    }

    #[test]
    fn empty_account_is_passed_as_empty_string() {
        let out = std::env::temp_dir().join(format!("authd-notif2-{}.txt", rand::random::<u32>()));
        let cmd = format!("printf '[%s]' \"$ACCOUNT\" > {}", out.display());
        send(&cmd, "alexa-announce", "", "BROKEN", "h");
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "[]");
        std::fs::remove_file(&out).ok();
    }

    #[test]
    fn empty_notify_cmd_is_noop() {
        send("", "gmail-cli", "alice@example.com", "BROKEN", "h");
        send("   ", "gmail-cli", "alice@example.com", "BROKEN", "h");
    }
}
