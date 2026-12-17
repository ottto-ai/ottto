//! Recheck paused work before claiming its slot or probing any member.
use super::{CandidateFile, OwnedActiveFile, ResumeContext, ScanIndex};

/// Every file a job holds: a group's members, else the singleton's file.
pub(in crate::snapshots) fn job_files(job: &OwnedActiveFile) -> Vec<&CandidateFile> {
    match job.group.as_ref() {
        Some(group) => group.members.iter().collect(),
        None => vec![&job.candidate],
    }
}

pub(super) fn allowed(
    job: &OwnedActiveFile,
    index: &ScanIndex,
    context: &ResumeContext<'_>,
) -> bool {
    let admission = &index.admission;
    if !admission.has_exclusions() {
        return true;
    }
    let Some(inventory) = context.inventory else {
        return false;
    };
    let captured = job.cursor.as_ref().and_then(|meta| meta.owner.as_deref());
    job_files(job).into_iter().all(|file| {
        !admission.excluded(&file.path)
            && !inventory
                .stopped
                .blocks(&file.path, inventory.owner_for_path(&file.path))
            && captured.is_none_or(|owner| !inventory.stopped.blocks(&file.path, Some(owner)))
    })
}
