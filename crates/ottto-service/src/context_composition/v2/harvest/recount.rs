//! Per-source recount journal, independent of the pin index so it survives a rollback.

use super::super::aggregate::Day;
use super::super::checkpoint::{write_json, Index};
use super::super::file::Source;
use super::super::window_upload::{absent, GENERATION_RANDOM_BITS};
use crate::context_counter::TYPE_RULES;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::{fs, io};

const SCHEMA: u32 = 1;

#[derive(Serialize, Deserialize)]
struct Binding {
    era: u64,
    epoch: u64,
    destination: String,
    machine_id: String,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    tries: u8,
    wait_until: Option<Day>,
    // The time bits alone, reserved before the read draws the random bits.
    r#gen: Option<u64>,
    // Generation of the live record at the last recount post.
    live: Option<u64>,
    posted_day: Option<Day>,
    posted_until: Option<Day>,
    behind: Option<Day>,
    ended: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct Journal {
    schema: u32,
    rule: u8,
    bound: Option<Binding>,
    selected: Option<Day>,
    highest: u64,
    files: BTreeMap<String, Entry>,
    unread: BTreeSet<String>,
    active: Option<String>,
    left: BTreeMap<String, u64>,
    done: u64,
    repaired: u64,
    lost: u8,
}

enum Saved {
    Missing,
    Newer(u64),
    Damaged,
    Known(Box<Journal>),
}

fn load(path: &Path) -> io::Result<Saved> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound && absent(path) => return Ok(Saved::Missing),
        Err(e) => return Err(e),
    };
    #[cfg(test)]
    super::super::checkpoint::record_read(bytes.len() as u64);
    Ok(match serde_json::from_slice::<Journal>(&bytes) {
        Ok(j) if j.schema != SCHEMA => Saved::Newer(0),
        Ok(j) if j.rule > TYPE_RULES => Saved::Newer(j.highest),
        Ok(j) => Saved::Known(Box::new(j)),
        // A different shape can still be a valid journal from a later build.
        Err(_) if serde_json::from_slice::<&serde_json::value::RawValue>(&bytes).is_ok() => {
            Saved::Newer(0)
        }
        Err(_) => Saved::Damaged,
    })
}

impl Journal {
    fn save(&self, path: &Path) -> io::Result<u64> {
        write_json(path, self)
    }
}

pub(super) fn begin(
    dir: &Path,
    source: Source,
    first_run: bool,
    index: &mut Index,
) -> io::Result<u64> {
    let path = dir.join(format!("recount-{}.json", source.label()));
    let saved = load(&path)?;
    let highest = match &saved {
        Saved::Known(j) => j.highest,
        Saved::Newer(highest) => *highest,
        Saved::Missing | Saved::Damaged => 0,
    };
    index.last_window_ms = index.last_window_ms.max(highest >> GENERATION_RANDOM_BITS);
    let lost = matches!(saved, Saved::Damaged);
    if matches!(saved, Saved::Newer(_)) || (!first_run && !lost) {
        return Ok(0);
    }
    Journal {
        schema: SCHEMA,
        rule: TYPE_RULES,
        highest,
        lost: u8::from(lost),
        ..Default::default()
    }
    .save(&path)
}
