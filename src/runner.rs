use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

pub fn run_command(cmd: &str, envs: &[(String, String)], timeout: Duration) -> CmdOutput {
    let mut child = match Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .envs(envs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return CmdOutput {
                exit_code: None,
                stdout: String::new(),
                stderr: format!("spawn failed: {e}"),
                timed_out: false,
            }
        }
    };
    let mut so = child.stdout.take().expect("piped stdout");
    let mut se = child.stderr.take().expect("piped stderr");
    let out_h = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = so.read_to_string(&mut s);
        s
    });
    let err_h = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = se.read_to_string(&mut s);
        s
    });
    let start = Instant::now();
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) => {
                if start.elapsed() > timeout {
                    // child was spawned with .process_group(0), so pgid == child pid
                    let rc = unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                    if rc != 0 {
                        eprintln!(
                            "authd: group kill failed (errno {}), killing direct child only",
                            std::io::Error::last_os_error()
                        );
                        let _ = child.kill();
                    }
                    let _ = child.wait();
                    timed_out = true;
                    break None;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => break None,
        }
    };
    CmdOutput {
        exit_code,
        stdout: out_h.join().unwrap_or_default(),
        stderr: err_h.join().unwrap_or_default(),
        timed_out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_stdout_and_exit() {
        let out = run_command("echo hi; exit 3", &[], Duration::from_secs(5));
        assert_eq!(out.stdout.trim(), "hi");
        assert_eq!(out.exit_code, Some(3));
        assert!(!out.timed_out);
    }

    #[test]
    fn passes_env() {
        let out = run_command(
            "echo $AUTHD_X",
            &[("AUTHD_X".into(), "ice".into())],
            Duration::from_secs(5),
        );
        assert_eq!(out.stdout.trim(), "ice");
    }

    #[test]
    fn kills_on_timeout() {
        let start = Instant::now();
        let out = run_command("sleep 30", &[], Duration::from_millis(300));
        assert!(out.timed_out);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn captures_stderr() {
        let out = run_command("echo oops >&2; exit 1", &[], Duration::from_secs(5));
        assert_eq!(out.stderr.trim(), "oops");
        assert_eq!(out.exit_code, Some(1));
    }
}
