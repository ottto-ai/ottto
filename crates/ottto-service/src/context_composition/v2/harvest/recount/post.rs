//! Keep each file whole through admission, its answer and publication.

use super::turn::MAX_READS;
use super::{Journal, NewCount, Pass, Report, UploadTarget};
use crate::context_composition::v2::checkpoint::Pin;
use crate::context_composition::v2::scope::shard_id;
use crate::context_composition::v2::window_upload::recount::{Body, Outcome};
#[cfg(test)]
use crate::context_composition::v2::window_upload::tests::recount::stop;

#[derive(Default)]
pub(super) struct Batch {
    body: Option<Body>,
    files: Vec<(String, NewCount)>,
    counts: Vec<usize>,
}

impl Batch {
    // Publishing one file changes its shard reference. Read another file of
    // that shard only after publication so the swap can verify the reference.
    pub(super) fn separate(&self, pin: Option<(&str, &Pin)>) -> bool {
        let Some((key, pin)) = pin else { return false };
        self.files.iter().any(|(_, new)| {
            pin.scope.as_ref() != Some(&new.ready.scope)
                || shard_id(key) == shard_id(&new.ready.key)
        })
    }

    pub(super) fn add(
        &mut self,
        pass: &Pass,
        journal: &mut Journal,
        target: &mut UploadTarget,
        report: &mut Report,
        (key, mut new): (String, NewCount),
    ) -> Result<(), ()> {
        loop {
            if self.body.is_none() {
                self.body = Some(pass.sender.replacement(
                    pass.run,
                    pass.source,
                    target.machine_id,
                    pass.cut.ok_or(())?,
                    &new,
                    &mut report.stats,
                )?);
            }
            if let Some(count) =
                self.body
                    .as_mut()
                    .ok_or(())?
                    .push(&pass.sender, &mut new, &mut report.stats)
            {
                self.counts.push(count);
                self.files.push((key, new));
                return Ok(());
            }
            if self.files.is_empty() {
                self.body = None;
                journal.end(&key, "too_big");
                return journal.save(&pass.path, &mut report.stats);
            }
            self.flush(pass, journal, target, report)?;
        }
    }

    pub(super) fn flush(
        &mut self,
        pass: &Pass,
        journal: &mut Journal,
        target: &mut UploadTarget,
        report: &mut Report,
    ) -> Result<(), ()> {
        let Some(body) = self.body.take() else {
            return Ok(());
        };
        let files = std::mem::take(&mut self.files);
        let counts = std::mem::take(&mut self.counts);
        let mut previous = Vec::new();
        let cut = pass.cut.ok_or(())?;
        let outcomes = body.post(
            &pass.sender,
            (pass.run, pass.source),
            target,
            &counts,
            &mut report.stats,
            |stats| {
                #[cfg(test)]
                stop("reserved")?;
                for (key, new) in &files {
                    let entry = journal.files.get_mut(key).ok_or(())?;
                    previous.push((entry.live, entry.posted_day, entry.posted_until));
                    entry.live = new.ready.live;
                    entry.posted_day = Some(pass.today);
                    entry.posted_until = Some(pass.today + (pass.today - cut + 1));
                }
                journal.save(&pass.path, stats)?;
                #[cfg(test)]
                stop("marked")?;
                report.posts += 1;
                Ok(())
            },
        )?;
        // Indexing names can enlarge a batch that fit with inline text.
        let Some(outcomes) = outcomes else {
            if files.len() == 1 {
                journal.end(&files[0].0, "too_big");
                return journal.save(&pass.path, &mut report.stats);
            }
            for file in files {
                self.add(pass, journal, target, report, file)?;
                self.flush(pass, journal, target, report)?;
            }
            return Ok(());
        };
        let mut unknown = false;
        for (((key, new), prior), outcome) in files.into_iter().zip(previous).zip(outcomes) {
            if matches!(outcome, Outcome::Applied) {
                pass.sender
                    .swap(pass.run, pass.source, target, new, &mut report.stats)?;
                journal.close(&key);
                continue;
            }
            let entry = journal.files.get_mut(&key).ok_or(())?;
            if matches!(outcome, Outcome::Unknown) {
                unknown = true;
            } else {
                (entry.live, entry.posted_day, entry.posted_until) = prior;
            }
            match outcome {
                Outcome::Expired => journal.end(&key, "nothing_in_range"),
                Outcome::TooBig => journal.end(&key, "too_big"),
                _ if journal.files[&key].tries >= MAX_READS => journal.end(&key, "gave_up"),
                _ => {}
            }
        }
        journal.save(&pass.path, &mut report.stats)?;
        #[cfg(test)]
        stop("closed")?;
        if unknown {
            Err(())
        } else {
            Ok(())
        }
    }
}
