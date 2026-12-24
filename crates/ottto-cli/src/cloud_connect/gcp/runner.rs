//! Run only the bundled script, with a fresh directory and no inherited environment.
use super::{internal, Failure};
use crate::sanitize_for_terminal;
use ottto_core::{
    bounded_file,
    session_launch::{launch_user, LaunchUser},
};
use ottto_protocol::{gcp_export_table, GcpSetupResult};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::os::unix::{
    ffi::OsStrExt,
    fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    process::CommandExt,
};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const SCRIPT: &[u8] = include_bytes!("../gcp_cloud_shell_v4.sh");
const SYSTEM: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

fn verify_script(script: &[u8]) -> Result<(), Failure> {
    if format!("{:x}", Sha256::digest(script)) != ottto_protocol::GCP_SCRIPT_PIN.1 {
        return Err(super::unverified_script());
    }
    Ok(())
}

unsafe extern "C" {
    fn setsid() -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn geteuid() -> u32;
    fn signal(number: i32, handler: usize) -> usize;
}

// The CLI runs one command. Catch terminal closure, Ctrl-C, Ctrl-\ and termination only
// while it owns a detached child. Keep the lock until its entire group stops.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);
extern "C" fn interrupt(_: i32) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

struct Signals(Vec<(i32, usize)>);

impl Signals {
    fn install() -> Result<Self, Failure> {
        let mut guard = Self(Vec::new());
        for number in [1, 2, 3, 15] {
            // SAFETY: signal takes a C handler or a sentinel. The handler only
            // stores an atomic flag, leaving termination and reaping to the CLI.
            let previous = unsafe { signal(number, interrupt as *const () as usize) };
            if previous == usize::MAX {
                return Err(internal(std::io::Error::last_os_error()));
            }
            guard.0.push((number, previous));
        }
        Ok(guard)
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for &(number, previous) in &self.0 {
            // SAFETY: restore the exact disposition returned by signal.
            unsafe {
                signal(number, previous);
            }
        }
    }
}

fn interrupted() -> Failure {
    Failure::new(
        "gcp_setup_interrupted",
        "Google Cloud setup was interrupted. Check the attempt before retrying.",
        "run_again",
    )
}

fn missing() -> Failure {
    Failure::new(
        "local_tools_missing",
        "Run the setup in Google Cloud Shell from the Ottto website.",
        "use_web",
    )
}

fn trusted(path: &Path) -> bool {
    let Ok(real) = path.canonicalize() else {
        return false;
    };
    let Ok(info) = real.metadata() else {
        return false;
    };
    path.is_absolute()
        && info.is_file()
        && (info.uid() == 0 || info.uid() == unsafe { geteuid() })
        && info.mode() & 0o022 == 0
        && info.mode() & 0o111 != 0
}

fn resolve(system: &str, candidates: &[PathBuf]) -> Result<String, Failure> {
    // Fixed absolute paths cannot be selected by the caller's working directory.
    let mut path = system.to_owned();
    for tool in ["gcloud", "jq"] {
        if tool == "jq" && std::env::split_paths(system).any(|dir| trusted(&dir.join(tool))) {
            continue;
        }
        let dir = candidates
            .iter()
            .find(|dir| trusted(&dir.join(tool)))
            .ok_or_else(missing)?;
        let dir = dir
            .to_str()
            .filter(|s| !s.contains(':'))
            .ok_or_else(missing)?;
        if !path.split(':').any(|p| p == dir) {
            path.push(':');
            path.push_str(dir);
        }
    }
    // Check the first executable on the resulting PATH, including any shadowing tool.
    for name in ["gcloud", "jq", "curl", "base64"] {
        let file = std::env::split_paths(&path)
            .map(|dir| dir.join(name))
            .find(|p| p.metadata().is_ok_and(|m| m.mode() & 0o111 != 0))
            .ok_or_else(missing)?;
        if !trusted(&file) {
            return Err(missing());
        }
    }
    if !trusted(Path::new("/bin/bash")) {
        return Err(missing());
    }
    Ok(path)
}

pub(super) struct Runner {
    user: LaunchUser,
    path: String,
    human: bool,
}

pub(super) struct Work(PathBuf);

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Work {
    pub(super) fn new() -> Result<Self, Failure> {
        #[cfg(test)]
        tests::flow::assert_setup_allowed();
        let dir =
            Path::new("/tmp").join(format!("ottto-{}", crate::cloud_connect::new_request_id()?));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(internal)?;
        Ok(Self(dir))
    }

    fn file(&self, name: &str) -> Result<File, Failure> {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(self.0.join(name))
            .map_err(internal)
    }

    pub(super) fn result(&self) -> Result<GcpSetupResult, Failure> {
        let bad = || {
            Failure::new(
                "gcp_setup_failed",
                "Could not verify the Google setup result.",
                "run_again",
            )
        };
        let bytes = bounded_file::read_checked(
            &self.0.join("result.json"),
            3000,
            bounded_file::Owner::User,
            true,
            |_, _| true,
        )
        .map_err(|_| bad())?;
        serde_json::from_slice(&bytes).map_err(|_| bad())
    }
}

impl Runner {
    pub(super) fn new(human: bool) -> Result<Self, Failure> {
        #[cfg(test)]
        if let Some(home) = std::env::var_os(tests::flow::HOME) {
            tests::flow::assert_setup_allowed();
            let home = PathBuf::from(home);
            if !home.join("gcloud").exists() {
                return Err(missing());
            }
            return Ok(Self {
                path: format!("{}:{SYSTEM}", home.display()),
                user: LaunchUser {
                    home,
                    name: "fixture".into(),
                },
                human,
            });
        }
        let user = launch_user().ok_or_else(missing)?;
        let mut candidates: Vec<PathBuf> = [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/opt/homebrew/share/google-cloud-sdk/bin",
            "/usr/local/share/google-cloud-sdk/bin",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        candidates.push(user.home.join("google-cloud-sdk/bin"));
        #[cfg(target_os = "linux")]
        candidates.extend([
            PathBuf::from("/usr/lib/google-cloud-sdk/bin"),
            PathBuf::from("/snap/bin"),
        ]);
        Ok(Self {
            user,
            path: resolve(SYSTEM, &candidates)?,
            human,
        })
    }

    pub(super) fn lock(&self) -> Result<File, Failure> {
        // Use the OS account's state folder even when the caller overrides HOME.
        let dir = self.user.home.join("Library/Application Support/Ottto");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .map_err(internal)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(dir.join("vertex.lock"))
            .map_err(internal)?;
        file.try_lock().map_err(|_| {
            Failure::new(
                "connect_busy",
                "Another Vertex setup or undo is running on this Mac.",
                "run_again",
            )
        })?;
        Ok(file)
    }

    pub(super) fn account(&self, deadline: Instant) -> Result<String, Failure> {
        let work = Work::new()?;
        let _signals = Signals::install()?;
        let value = self.execute(
            &work,
            Command::new("gcloud").args(["config", "get-value", "account"]),
            deadline,
            &mut Vec::new(),
        )?;
        Ok(value.trim().into())
    }

    pub(super) fn run(
        &self,
        work: &Work,
        args: &[String],
        deadline: Instant,
        choices: &mut Vec<String>,
    ) -> Result<String, Failure> {
        let _signals = Signals::install()?;
        verify_script(SCRIPT)?;
        #[cfg(not(test))]
        let script = SCRIPT;
        #[cfg(test)]
        let script = tests::flow::STUB;
        self.script(work, script, args, deadline, choices)
    }

    fn script(
        &self,
        work: &Work,
        script: &[u8],
        args: &[String],
        deadline: Instant,
        choices: &mut Vec<String>,
    ) -> Result<String, Failure> {
        let mut cmd = Command::new("/bin/bash");
        cmd.arg("-c")
            .arg(OsStr::from_bytes(script))
            .arg("ottto-gcp")
            .args(args);
        self.execute(work, &mut cmd, deadline, choices)
    }

    fn execute(
        &self,
        work: &Work,
        cmd: &mut Command,
        deadline: Instant,
        choices: &mut Vec<String>,
    ) -> Result<String, Failure> {
        cmd.env_clear()
            .env("HOME", &self.user.home)
            .env("USER", &self.user.name)
            .env("LOGNAME", &self.user.name)
            .env("PATH", &self.path)
            .env("LANG", "en_US.UTF-8")
            .env("TMPDIR", &work.0)
            .current_dir(&work.0)
            .stdin(Stdio::null())
            .stdout(work.file("out")?)
            .stderr(work.file("err")?);
        // SAFETY: setsid is async-signal-safe and does not access shared Rust state.
        unsafe {
            cmd.pre_exec(|| {
                if setsid() < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
        let discovery = cmd.get_args().any(|arg| arg == "--plan-only");
        // The standalone gcloud account read is part of undo.
        let undo = cmd.get_program() == "gcloud" || cmd.get_args().any(|arg| arg == "--undo");
        let timeout = || {
            let message = if discovery {
                "Billing export discovery timed out. Google setup has not started."
            } else if undo {
                "Google Cloud undo timed out. Some access may remain. Run the undo command again to finish removal."
            } else {
                "Google Cloud setup timed out. Some changes may be incomplete."
            };
            Failure::new("timed_out", message, "run_again")
        };
        if Instant::now() >= deadline {
            return Err(timeout());
        }
        if INTERRUPTED.load(Ordering::Relaxed) {
            return Err(interrupted());
        }
        let mut child = cmd.spawn().map_err(internal)?;
        let status = loop {
            match child.try_wait() {
                Ok(Some(_)) if INTERRUPTED.load(Ordering::Relaxed) => return Err(interrupted()),
                Ok(Some(status)) => break status,
                Ok(None) if !INTERRUPTED.load(Ordering::Relaxed) && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                other => {
                    // Leave the leader unreaped through the grace period, so the group ID
                    // cannot be reused even if bash exits before its children.
                    let group = -(child.id() as i32);
                    unsafe {
                        kill(group, 15);
                    }
                    std::thread::sleep(Duration::from_secs(5));
                    unsafe {
                        kill(group, 9);
                    }
                    let _ = child.wait();
                    if INTERRUPTED.load(Ordering::Relaxed) {
                        return Err(interrupted());
                    }
                    return Err(other.err().map_or_else(timeout, internal));
                }
            }
        };
        // The discovery plan names a disposable view. Only show the bound plan.
        if status.success() && discovery {
            return fs::read_to_string(work.0.join("out")).map_err(internal);
        }
        let raw = fs::read(work.0.join("err")).map_err(internal)?;
        let mut lines = Vec::new();
        let mut skip = false;
        for line in String::from_utf8_lossy(&raw).lines() {
            if skip {
                skip = false;
                continue;
            }
            if line.starts_with("Stopped part way.") {
                skip = true;
                continue;
            }
            // Removing anything by hand is safe only after a cancel settled the
            // attempt, and undo runs only then. It prints the same instructions.
            if !undo && line.starts_with("Remove by hand ") {
                break;
            }
            let safe = sanitize_for_terminal(line);
            if self.human {
                eprintln!("{safe}");
            }
            lines.push(safe);
        }
        if !status.success() {
            let mut error = failure(status.code(), &lines, choices);
            if status.code() == Some(6) && undo {
                error.next_action = "none".into();
            }
            return Err(error);
        }
        fs::read_to_string(work.0.join("out")).map_err(internal)
    }
}

fn failure(exit: Option<i32>, lines: &[String], choices: &mut Vec<String>) -> Failure {
    let reason = lines
        .iter()
        .rev()
        .find(|s| s.starts_with("Stopped:"))
        .map_or("Google Cloud setup could not finish.", String::as_str);
    let network = lines.iter().any(|s| {
        let s = s.to_ascii_lowercase();
        s == "http 000."
            || s.starts_with("http 000 (")
            || [
                "could not resolve proxy:",
                "proxy connect aborted",
                "proxy authentication required",
                "proxyerror:",
                "tls handshake failed",
                "ssl certificate problem:",
                "certificate verify failed",
                "certificate_verify_failed",
            ]
            .iter()
            .any(|term| s.contains(term))
    });
    let (code, action) = match exit {
        Some(3) => (
            "gcp_preflight_failed",
            if network { "use_web" } else { "run_again" },
        ),
        Some(4) => {
            for line in lines {
                if let Some((n, table)) = line.trim().split_once(") ") {
                    if n.parse::<usize>().is_ok() && gcp_export_table(table).is_some() {
                        choices.push(table.into())
                    }
                }
            }
            ("table_choice_needed", "fix_flags")
        }
        Some(5) => ("gcp_setup_failed", "run_again"),
        Some(6) => (
            "gcp_setup_refused",
            if lines
                .iter()
                .any(|line| line.contains("Start a new connection."))
            {
                "restart"
            } else if reason.contains("standard Google Cloud billing export") {
                "use_web"
            } else {
                "run_again"
            },
        ),
        _ => ("internal", "none"),
    };
    let mut error = Failure::new(code, reason, action);
    // A later failure can replace the final Stopped line on a partial undo.
    // Retain the script's unresolved grants without copying arbitrary tool output.
    let unresolved: Vec<_> = lines
        .iter()
        .map(String::as_str)
        .filter(|line| line.starts_with("Could not remove the Monitoring binding for "))
        .collect();
    if let Some(start) = lines
        .iter()
        .position(|line| line.starts_with("Remove by hand "))
    {
        error.reason = Some(lines[start..].join("\n").into());
    } else if !unresolved.is_empty() {
        error.reason = Some(unresolved.join("\n").into());
    }
    error
}

#[cfg(test)]
mod tests;
