//! Recheck paused work before claiming its slot or probing any member.
use super::{CandidateFile, OwnedActiveFile, ScanIndex};

/// Every file a job holds: a group's members, else the singleton's file.
pub(in crate::snapshots) fn job_files(job: &OwnedActiveFile) -> Vec<&CandidateFile> {
    match job.group.as_ref() {
        Some(group) => group.members.iter().collect(),
        None => vec![&job.candidate],
    }
}

pub(super) fn allowed(job: &OwnedActiveFile, index: &ScanIndex) -> bool {
    let allowed = |file: &CandidateFile| !index.admission.excluded(&file.path);
    match &job.group {
        Some(group) => group.members.iter().all(allowed),
        None => allowed(&job.candidate),
    }
}
