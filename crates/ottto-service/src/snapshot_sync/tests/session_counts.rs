//! Measurement only. Input is synthetic JSONL of already classified evidence.
//! Both layouts use scratch copies of the current records table.
use crate::context_composition::thread_cpu_micros;
use crate::retry_allocation_probe::{caller_thread_stats, measure_caller_thread};
use crate::test_scratch::ScratchDir;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader, BufWriter, Seek, SeekFrom, Write};
use std::{fs::File, path::Path};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Base,
    Probe,
    Scoped,
    All,
}

type Hash = [u8; 32];
fn hash(id: u64) -> Hash {
    Sha256::digest(id.to_be_bytes()).into()
}

// Fixed-width witness. Call identity covers tool, input and owner links.
// Result and delivery are independent. Each has a sticky conflict state.
#[derive(Default, Clone, Copy)]
struct Proof {
    links: [Hash; 3],
    values: [u64; 3],
}

impl Proof {
    fn merge(mut self, other: Self) -> Self {
        for i in 0..3 {
            if other.links[i] == [0; 32] {
                continue;
            }
            if self.links[i] == [0; 32] {
                self.links[i] = other.links[i];
                self.values[i] = other.values[i];
            } else if self.links[i] != other.links[i] || self.values[i] != other.values[i] {
                self.links[i] = [255; 32];
                self.values[i] = 0;
            }
        }
        self
    }

    // Attempts, result sizes, skill sizes, confirmed receipts and comparison failures.
    fn totals(self) -> [i64; 5] {
        let [kind, result, instructions] = self.values;
        let sized = matches!(kind, 2..=4);
        [
            i64::from(kind > 0),
            if sized { result as i64 } else { 0 },
            if kind == 1 { instructions as i64 } else { 0 },
            i64::from(kind == 5 && result == 1),
            i64::from(kind > 5 && result == 2),
        ]
    }

    fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(120);
        for (link, value) in self.links.iter().zip(self.values) {
            bytes.extend(link);
            bytes.extend(value.to_le_bytes());
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> Self {
        let mut proof = Self::default();
        for (i, chunk) in bytes.chunks_exact(40).enumerate() {
            proof.links[i].copy_from_slice(&chunk[..32]);
            proof.values[i] = u64::from_le_bytes(chunk[32..].try_into().unwrap());
        }
        proof
    }
}

#[derive(Default, Debug, PartialEq)]
struct Work {
    reads: usize,
    writes: usize,
    parked: isize,
    payload: i64,
}

fn get(db: &Connection, key: &[u8], pos: i64, work: &mut Work) -> Option<Vec<u8>> {
    let row = db
        .prepare_cached(
            "SELECT inline_value FROM records WHERE kind='measure' AND key_bytes=? AND position=?",
        )
        .unwrap()
        .query_row(params![key, pos], |r| r.get(0))
        .optional()
        .unwrap();
    work.reads += usize::from(row.is_some());
    row
}

fn put(db: &Connection, key: &[u8], pos: i64, value: &[u8], fresh: bool, work: &mut Work) {
    let digest = Sha256::digest(value);
    let checksum = Sha256::new()
        .chain_update(key)
        .chain_update(pos.to_be_bytes())
        .chain_update(digest)
        .finalize();
    work.writes += db
        .prepare_cached("INSERT OR REPLACE INTO records VALUES('measure',?,?,1,NULL,?,?,?,0,?)")
        .unwrap()
        .execute(params![
            key,
            pos,
            &digest[..16],
            &checksum[..16],
            value.len(),
            value
        ])
        .unwrap();
    if fresh {
        work.payload += (key.len() + value.len() + 32) as i64;
    }
}

fn lookup(
    db: &Connection,
    mode: Mode,
    file: u64,
    id: Hash,
    work: &mut Work,
) -> (Vec<u8>, i64, Option<Proof>) {
    let mut key = hash(file).to_vec();
    if mode != Mode::Probe {
        key.extend(id);
        let proof = get(db, &key, 0, work).map(|v| Proof::decode(&v));
        return (key, 0, proof);
    }
    let mut pos = (i64::from_be_bytes(id[..8].try_into().unwrap()) & i64::MAX).max(1);
    loop {
        match get(db, &key, pos, work) {
            None => return (key, pos, None),
            Some(v) if v[..32] == id => return (key, pos, Some(Proof::decode(&v[32..]))),
            _ => pos = pos.checked_add(1).unwrap_or(1),
        }
    }
}

// The same call can arrive in pieces in either member. Replace its contribution
// once in the group totals. Never copy the joined proof into either member.
fn flush(
    db: &Connection,
    mode: Mode,
    files: [u64; 2],
    staged: &mut Vec<(Hash, Proof)>,
    totals: &mut [i64; 5],
    work: &mut Work,
) {
    if let Some(stats) = caller_thread_stats() {
        work.parked = work.parked.max(stats.requested_live);
    }
    for (id, delta) in staged.drain(..) {
        let (key, pos, prior) = lookup(db, mode, files[0], id, work);
        let old = prior.unwrap_or_default();
        let next = old.merge(delta);
        let peer = if files[1] > 0 {
            lookup(db, mode, files[1], id, work).2.unwrap_or_default()
        } else {
            Proof::default()
        };
        let before = old.merge(peer).totals();
        let after = next.merge(peer).totals();
        for i in 0..5 {
            totals[i] += after[i] - before[i];
        }
        let mut bytes = next.encode();
        if mode == Mode::Probe {
            bytes.splice(..0, id);
        }
        put(db, &key, pos, &bytes, prior.is_none(), work);
    }
}

fn pass(
    db: &Connection,
    mode: Mode,
    files: [u64; 2],
    path: &Path,
    offset: u64,
) -> (Work, [i64; 5]) {
    let mut work = Work::default();
    let mut input = File::open(path).unwrap();
    input.seek(SeekFrom::Start(offset)).unwrap();
    let mut totals = [0; 5];
    let group = hash(if files[1] == 0 {
        files[0]
    } else {
        files[0].min(files[1])
    });
    let tx = db.unchecked_transaction().unwrap();
    let saved = (mode != Mode::Base)
        .then(|| get(&tx, &group, 0, &mut work))
        .flatten();
    if let Some(bytes) = &saved {
        for (n, chunk) in totals.iter_mut().zip(bytes.chunks_exact(8)) {
            *n = i64::from_le_bytes(chunk.try_into().unwrap());
        }
    }
    let mut staged = Vec::<(Hash, Proof)>::new();
    for line in BufReader::new(input).lines() {
        let [id, kind, phase, link, value]: [u64; 5] =
            serde_json::from_str(&line.unwrap()).unwrap();
        if mode == Mode::Base || (mode != Mode::All && kind > 5) {
            continue;
        }
        let key = hash(id);
        let mut fact = Proof::default();
        fact.links[phase as usize] = hash(link);
        fact.values[phase as usize] = value;
        if let Some((last, proof)) = staged.last_mut() {
            if *last == key {
                *proof = proof.merge(fact);
                continue;
            }
        }
        if staged.len() == 64 {
            flush(&tx, mode, files, &mut staged, &mut totals, &mut work);
        }
        staged.push((key, fact));
    }
    if !staged.is_empty() {
        flush(&tx, mode, files, &mut staged, &mut totals, &mut work);
        let encoded: Vec<_> = totals.iter().flat_map(|v| v.to_le_bytes()).collect();
        put(&tx, &group, 0, &encoded, saved.is_none(), &mut work);
    }
    tx.commit().unwrap();
    (work, totals)
}

// Two ordered ranges, one proof per cursor, for a change in membership.
fn reconcile(db: &Connection, mode: Mode) -> (usize, [i64; 5]) {
    let sql = "SELECT key_bytes,position,inline_value FROM records WHERE kind='measure' AND key_bytes>=? AND key_bytes<? ORDER BY key_bytes,position";
    let mut left = db.prepare(sql).unwrap();
    let mut right = db.prepare(sql).unwrap();
    let range = |file| {
        let lower = hash(file).to_vec();
        let mut upper = lower.clone();
        upper.extend([255; 33]);
        [lower, upper]
    };
    let decode = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Option<(Hash, Proof)>> {
        let key: Vec<u8> = r.get(0)?;
        let pos: i64 = r.get(1)?;
        let v: Vec<u8> = r.get(2)?;
        if pos == 0 && key.len() == 32 {
            return Ok(None);
        }
        let (id, body) = if mode == Mode::Probe {
            v.split_at(32)
        } else {
            (&key[32..], v.as_slice())
        };
        Ok(Some((id.try_into().unwrap(), Proof::decode(body))))
    };
    let mut a = left
        .query_map(range(1), decode)
        .unwrap()
        .filter_map(Result::unwrap)
        .peekable();
    let mut b = right
        .query_map(range(2), decode)
        .unwrap()
        .filter_map(Result::unwrap)
        .peekable();
    let mut totals = [0; 5];
    let mut reads = 0;
    while a.peek().is_some() || b.peek().is_some() {
        let take = |row: &(Hash, Proof)| {
            if mode == Mode::Probe {
                i64::from_be_bytes(row.0[..8].try_into().unwrap()) & i64::MAX
            } else {
                0
            }
        };
        let proof = match (a.peek(), b.peek()) {
            (Some(x), Some(y)) if x.0 == y.0 => {
                reads += 1;
                a.next().unwrap().1.merge(b.next().unwrap().1)
            }
            (Some(x), Some(y)) if (take(x), x.0) > (take(y), y.0) => b.next().unwrap().1,
            (None, _) => b.next().unwrap().1,
            _ => a.next().unwrap().1,
        };
        reads += 1;
        for (total, n) in totals.iter_mut().zip(proof.totals()) {
            *total += n;
        }
    }
    (reads, totals)
}

fn emit(out: &mut impl Write, id: u64, kind: u64, phase: u64) {
    let value = match phase {
        0 => kind,
        1 if kind == 5 => 1,
        1 if kind > 5 => 2,
        _ => 10,
    };
    writeln!(out, "[{id},{kind},{phase},{},{value}]", id * 3 + phase).unwrap();
}

fn history(path: &Path, count: u64, part: &str) {
    let mut out = BufWriter::new(File::create(path).unwrap());
    for id in 1..=count {
        let kind = 1 + (id - 1) % 10;
        if part != "outputs" {
            emit(&mut out, id, kind, 0);
        }
        if part != "calls" {
            emit(&mut out, id, kind, 1);
            if kind == 1 {
                emit(&mut out, id, kind, 2);
            }
        }
    }
    out.flush().unwrap();
}

fn disk(db: &Connection) -> i64 {
    db.query_row(
        "SELECT page_count*page_size FROM pragma_page_count, pragma_page_size",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

fn run(mode: Mode, case: &str, n: u64) -> (Work, isize) {
    let dir = ScratchDir::new("session-counts");
    let path = dir.join("one.jsonl");
    let peer = dir.join("two.jsonl");
    let store = dir.join("scratch.db");
    let mut db = Connection::open(&store).unwrap();
    db.execute_batch(include_str!(
        "../../snapshots/state_v2/sqlite/migrations/revision_1.sql"
    ))
    .unwrap();
    let empty = disk(&db);
    let split = case == "split";
    let paired = split || case == "twins";
    let files = [1, if paired { 2 } else { 0 }];
    let cold = case == "cold";
    history(
        &path,
        if cold { 100 } else { n },
        if split || case == "open" {
            "calls"
        } else {
            "both"
        },
    );
    let (seed, mut totals) = pass(&db, mode, files, &path, 0);
    let mut seed_writes = seed.writes;
    if cold && mode != Mode::Base {
        let tx = db.unchecked_transaction().unwrap();
        let mut work = Work::default();
        let mut bytes = Proof::default().encode();
        if mode == Mode::Probe {
            bytes.splice(..0, hash(1));
        }
        for file in 10..10 + n {
            let (key, pos, _) = lookup(&tx, mode, file, hash(1), &mut work);
            put(&tx, &key, pos, &bytes, true, &mut work);
            put(&tx, &hash(file), 0, &[0; 40], true, &mut work);
        }
        seed_writes += work.writes;
        tx.commit().unwrap();
    }
    if paired {
        history(&peer, n, if split { "outputs" } else { "both" });
        let (seed, joined) = pass(&db, mode, [2, 1], &peer, 0);
        seed_writes += seed.writes;
        totals = joined;
        let start = thread_cpu_micros().unwrap();
        let ((reads, streamed), heap) = measure_caller_thread(|| reconcile(&db, mode));
        let cpu = thread_cpu_micros().unwrap() - start;
        assert_eq!(streamed, totals);
        eprintln!(
            "COUNTS_JOIN {mode:?} {case} {n} {reads} {} {} {cpu}",
            heap.requested_live, heap.requested_peak_with_overlap
        );
    }
    let before = disk(&db);
    let mut samples = Vec::new();
    let mut result = None;
    for tick in 0..9 {
        let offset = path.metadata().unwrap().len();
        let mut out = File::options().append(true).open(&path).unwrap();
        for kind in 1..=if case == "tiny" { 1 } else { 10 } {
            if matches!(case, "open" | "restart" | "twins" | "split") {
                let old = tick * 10 + kind;
                emit(&mut out, old, kind, 1);
                if kind == 1 {
                    emit(&mut out, old, kind, 2);
                }
            }
            let id = 100_000 + tick * 10 + kind;
            emit(&mut out, id, kind, 0);
            emit(&mut out, id, kind, 1);
            if kind == 1 {
                emit(&mut out, id, kind, 2);
            }
        }
        drop(out);
        if case == "restart" {
            drop(db);
            db = Connection::open(&store).unwrap();
        }
        let ((work, after, cpu), heap) = measure_caller_thread(|| {
            let start = thread_cpu_micros().unwrap();
            let (work, after) = pass(&db, mode, files, &path, offset);
            (work, after, thread_cpu_micros().unwrap() - start)
        });
        let expected = match (mode, case) {
            (Mode::Base, _) => [0; 5],
            (Mode::All, "open") => [10, 60, 20, 2, 10],
            (_, "open") => [5, 60, 20, 2, 0],
            (_, "tiny") => [1, 0, 10, 0, 0],
            (Mode::All, _) => [10, 30, 10, 1, 5],
            _ => [5, 30, 10, 1, 0],
        };
        for i in 0..5 {
            assert_eq!(after[i] - totals[i], expected[i]);
        }
        totals = after;
        samples.push(cpu);
        if tick == 8 {
            samples.sort_unstable();
            eprintln!(
                "COUNTS_TAIL {mode:?} {case} {n} {seed_writes} {} {} {} {} {} {} {} {} {} {}",
                before - empty,
                work.reads,
                work.writes,
                work.parked,
                heap.requested_live,
                heap.requested_peak_with_overlap,
                work.payload,
                disk(&db) - before,
                samples[4],
                offset
            );
            result = Some((work, heap.requested_live));
        }
    }
    if mode != Mode::Base {
        // A second delivery after settlement and restart revokes the old size.
        drop(db);
        db = Connection::open(&store).unwrap();
        let offset = path.metadata().unwrap().len();
        writeln!(
            File::options().append(true).open(&path).unwrap(),
            "[100001,1,2,7,11]"
        )
        .unwrap();
        let (_, after) = pass(&db, mode, files, &path, offset);
        assert_eq!(after[2], totals[2] - 10);
        assert_eq!(after[0], totals[0]);
        // Without a witness the same delta looks like an orphan.
        assert_eq!(
            Proof {
                links: [[0; 32], [0; 32], hash(7)],
                values: [0, 0, 11]
            }
            .totals(),
            [0; 5]
        );
    }
    result.unwrap()
}

/// [behaviour] Hold the appended bytes fixed while changing only history.
#[test]
fn counts_same_tail_different_history() {
    for mode in [Mode::Base, Mode::Scoped, Mode::Probe, Mode::All] {
        for case in [
            "settled", "open", "cold", "restart", "twins", "split", "tiny",
        ] {
            assert_eq!(
                run(mode, case, 100),
                run(mode, case, 10_000),
                "{mode:?} {case}"
            );
        }
    }
}
