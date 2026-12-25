//! One Codex CLI child process, owned until it is stopped and reaped.

use std::process::{ChildStdin, ChildStdout};

/// One Codex CLI child (`codex cloud list`, the limits probe's `codex
/// app-server`), started by `Command::process_group(0)` as the leader of its
/// own group, owned until it is stopped and reaped.
#[cfg(unix)]
pub(crate) struct CodexChild {
    child: Option<crate::local_resource_diagnostics::cli_children::MeasuredChild>,
}

#[cfg(unix)]
impl CodexChild {
    pub(crate) fn new(
        child: crate::local_resource_diagnostics::cli_children::MeasuredChild,
    ) -> Self {
        Self { child: Some(child) }
    }

    /// The child's stdin and stdout pipes.
    pub(crate) fn take_pipes(&mut self) -> (Option<ChildStdin>, Option<ChildStdout>) {
        let child = self.child.as_mut().expect("owned codex child");
        (child.stdin.take(), child.stdout.take())
    }

    pub(crate) fn exited(&self) -> std::io::Result<bool> {
        let child = self.child.as_ref().expect("owned codex child");
        crate::process_guard::exited(child).or_else(|error| {
            if error.kind() == std::io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(error)
            }
        })
    }

    /// Ends the child without cutting off a login refresh it may be making:
    /// the caller has closed its stdin (or it had none) and its output reader.
    pub(crate) fn stop_and_reap(&mut self) -> std::io::Result<std::process::ExitStatus> {
        crate::process_guard::stop_group_and_reap(
            self.child.take().expect("owned codex child"),
            crate::agent_status::codex_child_drain(),
        )
    }
}

#[cfg(unix)]
impl Drop for CodexChild {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.stop_and_reap();
        }
    }
}
