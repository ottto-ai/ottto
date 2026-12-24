//! The gate an upload pass sends with, checked once when the pass opens.
use super::{Gate, Index, Run, Sender, Source, SourceStats, UploadTarget};
use time::OffsetDateTime;

pub(in crate::context_composition::v2) struct Opened {
    pub(super) build: String,
    pub(super) gate: Gate,
    pub(super) source: Source,
}

impl Opened {
    /// Refresh the hint and check that the pass can still send.
    pub(super) fn new(
        run: &Run,
        source: Source,
        index: &mut Index,
        target: &mut UploadTarget,
        stats: &mut SourceStats,
    ) -> Option<Self> {
        let pass = &index.gate;
        (pass.counting() && !stats.cut).then_some(())?;
        let hint = target.uploader.window_hint().ok()?;
        let Some(mut gate) = Gate::refresh(
            (&run.state_dir, run.clock),
            OffsetDateTime::now_utc,
            source,
            hint,
            Some(target),
            Some(pass),
            stats,
        ) else {
            stats.count("fenced", 1);
            return None;
        };
        gate.restore_check(index);
        let pass = &index.gate;
        if !gate.same_pass(pass)
            || !gate.fresh_hint
            || !gate.active()
            || !gate.recent()
            || gate.current.folders != pass.current.folders
        {
            stats.count("fenced", 1);
            return None;
        }
        // A same-day hint can be newer in the pass than in the install record.
        let newest =
            (pass.latest.get(&gate.current.destination)).is_none_or(|&at| gate.current.at >= at);
        gate.current.token_types &= newest;
        gate.current.instruction_paths &= newest;
        Some(Self::from_gate(source, gate))
    }

    pub(in crate::context_composition::v2) fn from_gate(source: Source, gate: Gate) -> Self {
        let build =
            ottto_core::compiled_build_id().unwrap_or_else(ottto_core::compiled_release_version);
        Self {
            build,
            gate,
            source,
        }
    }

    /// Capture folder assignments once for the pass.
    pub(in crate::context_composition::v2) fn sender(&self) -> Option<Sender<'_>> {
        let folders = if self.gate.current.folders {
            let (product, _) = crate::context_composition::v2::harvest::source_order(0)
                .into_iter()
                .find(|p| p.1 == self.source)?;
            let home = crate::snapshot_sync::home_dir().ok()?;
            crate::snapshot_roots::folders::Page::capture(product, &home, &[]).ok()
        } else {
            None
        };
        Some(Sender {
            gate: &self.gate,
            folders,
            build: &self.build,
        })
    }
}
