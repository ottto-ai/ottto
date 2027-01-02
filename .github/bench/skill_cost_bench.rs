//! Measuring only, never merged: processor time, peak memory and saved bytes of
//! one read from the start and of twenty reads that continue from the saved
//! place. Every line is made up.
use super::*;
use std::io::{BufWriter, Write as _};

const BODY: &str = "This made-up sentence stands for one line of ordinary command output, number ";

struct Shape {
    calls: usize,
    /// Every how many calls one reads a skill file.
    skill_every: usize,
    /// Lines of an ordinary answer, and of the one long answer.
    lines: usize,
    long: usize,
    /// Skill files per reading call, and whether its answer never comes.
    names: usize,
    open: bool,
}

fn shape(name: &str) -> Shape {
    match name {
        "usual" => Shape {
            calls: 234,
            skill_every: 40,
            lines: 50,
            long: 1_400,
            names: 1,
            open: false,
        },
        "large" => Shape {
            calls: 1_390,
            skill_every: 40,
            lines: 110,
            long: 12_000,
            names: 1,
            open: false,
        },
        // Every call names forty skills and its answer shows all of them.
        "worst" => Shape {
            calls: 300,
            skill_every: 1,
            lines: 400,
            long: 12_000,
            names: 40,
            open: false,
        },
        // Every call names forty skills and no answer ever comes.
        "waiting" => Shape {
            calls: 300,
            skill_every: 1,
            lines: 50,
            long: 50,
            names: 40,
            open: true,
        },
        other => panic!("unknown shape {other}"),
    }
}

/// The longest name that is kept, where every call reads many skills.
fn skill(s: &Shape, i: usize) -> String {
    let width = if s.names > 1 { 120 } else { 1 };
    format!("made-up-{i:0>width$}")
}

fn command(s: &Shape, i: usize) -> String {
    if i % s.skill_every == 0 {
        let files: Vec<String> = (0..s.names)
            .map(|n| format!(".agents/skills/{}/SKILL.md", skill(s, i + n)))
            .collect();
        return format!(
            "cd /tmp/made-up && cat {} | head -400; git status --short",
            files.join(" ")
        );
    }
    format!("cd /tmp/made-up && rg -n 'word-{i}' src docs | head -40; git log --oneline -5; sed -n '1,80p' src/file_{i}.rs")
}

fn answer(s: &Shape, i: usize) -> String {
    let mut text = String::new();
    if i % s.skill_every == 0 {
        for n in 0..s.names {
            text += &format!(
                "---\nname: {}\ndescription: A made-up skill.\n---\n\n# Made up\n\n",
                skill(s, i + n)
            );
            for line in 0..20 {
                text += &format!("{BODY}{line}\n");
            }
        }
    }
    for line in 0..if i == s.calls / 2 { s.long } else { s.lines } {
        text += &format!("{BODY}{line}\n");
    }
    text
}

/// One call, its answer and the usage around them, in the source's own shape.
trait Lines: FixtureSource {
    fn call(s: &Shape, i: usize) -> Vec<String>;
}
fn at(i: usize) -> String {
    format!(
        "2026-10-20T{:02}:{:02}:{:02}Z",
        i / 3600,
        i / 60 % 60,
        i % 60
    )
}
impl Lines for Claude {
    fn call(s: &Shape, i: usize) -> Vec<String> {
        let session = "5f0c2a8e-1111-4222-8333-944445555777";
        let id = format!("toolu_bench_{i:05}");
        let mut out = vec![
            json!({"type":"assistant","sessionId":session,"uuid":format!("ba-{i}"),
            "timestamp":at(i),"cwd":"/tmp/tail-claude","requestId":format!("req_b{i:05}"),
            "message":{"id":format!("msg_b{i:05}"),"type":"message","role":"assistant",
                "model":"claude-opus-4-1","stop_reason":"tool_use","content":[{"type":"tool_use",
                    "id":id,"name":"Bash","input":{"command":command(s, i)}}],
                "usage":{"input_tokens":10,"cache_creation_input_tokens":0,
                    "cache_read_input_tokens":0,"output_tokens":5}}})
            .to_string(),
        ];
        if !s.open {
            out.push(
                json!({"type":"user","sessionId":session,"uuid":format!("bu-{i}"),
                "parentUuid":format!("ba-{i}"),"timestamp":at(i),"cwd":"/tmp/tail-claude",
                "message":{"role":"user","content":[{"type":"tool_result","tool_use_id":id,
                    "is_error":false,"content":answer(s, i)}]}})
                .to_string(),
            );
        }
        out
    }
}
impl Lines for Codex {
    fn call(s: &Shape, i: usize) -> Vec<String> {
        let id = format!("call_bench_{i:05}");
        let line = |payload: Value| {
            json!({"timestamp":at(i),"type":"response_item","payload":payload}).to_string()
        };
        let code = format!(
            "text(await tools.exec_command({{\"cmd\":{}}}));\n",
            json!(command(s, i))
        );
        let mut out = vec![line(
            json!({"type":"custom_tool_call","status":"completed","call_id":id,
            "name":"exec","input":code}),
        )];
        if !s.open {
            out.push(line(
                json!({"type":"custom_tool_call_output","call_id":id,"output":[
                {"type":"input_text","text":"Script completed\nWall time 0.1 seconds\nOutput:\n"},
                {"type":"input_text","text":answer(s, i)}]}),
            ));
        }
        out
    }
}

fn write<S: Lines>(file: File, s: &Shape, calls: std::ops::Range<usize>) {
    let mut out = BufWriter::new(file);
    for i in calls {
        for line in S::call(s, i) {
            writeln!(out, "{line}").unwrap();
        }
    }
    out.flush().unwrap();
}

fn cpu() -> f64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the clock id is valid and `t` is a complete timespec.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) },
        0
    );
    t.tv_sec as f64 * 1e3 + t.tv_nsec as f64 / 1e6
}
fn status(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|line| line.starts_with(field))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}
/// Loads the whole program file, so that no later peak counts its pages.
fn load_program() {
    let exe = std::env::current_exe().unwrap();
    let exe = exe.to_str().unwrap();
    let mut loaded = 0;
    for line in std::fs::read_to_string("/proc/self/maps").unwrap().lines() {
        if !line.ends_with(exe) || !line.split_whitespace().nth(1).unwrap().starts_with('r') {
            continue;
        }
        let (from, to) = line
            .split_whitespace()
            .next()
            .unwrap()
            .split_once('-')
            .unwrap();
        let at = |hex| usize::from_str_radix(hex, 16).unwrap();
        let (from, to) = (at(from), at(to));
        // SAFETY: the range is a readable mapping of this process; 22 is
        // MADV_POPULATE_READ, which only loads pages.
        let done = unsafe { libc::madvise(from as *mut libc::c_void, to - from, 22) };
        assert_eq!(done, 0, "{}", std::io::Error::last_os_error());
        loaded += to - from;
    }
    assert!(loaded > 0);
    println!("SKILL_COST program_kb={}", loaded / 1024);
}
/// What `work` costs: milliseconds, and kilobytes above what was held before.
fn measured<T>(label: &str, work: impl FnOnce() -> T) -> T {
    std::fs::write("/proc/self/clear_refs", "5").unwrap();
    let (held, before) = (status("VmRSS:"), cpu());
    let result = work();
    println!(
        "SKILL_COST {label} ms={:.1} peak_kb={}",
        cpu() - before,
        status("VmHWM:").saturating_sub(held)
    );
    result
}

fn run<S: Lines>(app: &str, name: &str) {
    let s = shape(name);
    let mut route = route_for(S::INDEX);
    let path = route.dir.join(S::name());
    rewrite(&path, &S::lines(3));
    let grow = || {
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
    };
    write::<S>(grow(), &s, 0..s.calls);
    println!(
        "SKILL_COST {app} {name} file_kb={}",
        path.metadata().unwrap().len() / 1024
    );
    load_program();
    let key = measured(&format!("{app} {name} start"), || {
        let (tail, native) = complete::<S>(&route, &path, None, |_| {});
        let key = tail.key.clone();
        assert!(tail.publish(&native));
        route.save(false);
        key
    });
    let small = Shape { long: s.lines, ..s };
    for round in 0..20 {
        let from = s.calls + round * 5;
        write::<S>(grow(), &small, from..from + 5);
    }
    // All twenty growths are written first and read one by one below.
    let whole = std::fs::read(&path).unwrap();
    let ends: Vec<usize> = {
        let lines: Vec<usize> = whole
            .iter()
            .enumerate()
            .filter(|(_, b)| **b == b'\n')
            .map(|(i, _)| i + 1)
            .collect();
        let per = 5 * if s.open { 1 } else { 2 };
        (1..=20)
            .map(|round| lines[lines.len() - 1 - (20 - round) * per])
            .collect()
    };
    let start = ends[0].min(whole.len());
    let first = {
        let lines: Vec<usize> = whole
            .iter()
            .enumerate()
            .filter(|(_, b)| **b == b'\n')
            .map(|(i, _)| i + 1)
            .collect();
        lines[lines.len() - 1 - 20 * 5 * if s.open { 1 } else { 2 }]
    };
    assert!(first < start);
    File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(first as u64)
        .unwrap();
    measured(&format!("{app} {name} go_on"), || {
        let mut from = first;
        for end in ends {
            grow().write_all(&whole[from..end]).unwrap();
            from = end;
            let Load::Reused(taken, Some(base)) = load_at::<S>(&route, &path, &key) else {
                panic!("the saved place is used");
            };
            let mut parser = open::<S>(&path);
            let Ok(mode) = parser.prepare_acquisition(Some(taken), &scope(), NOW) else {
                panic!("the read prepares");
            };
            assert!(matches!(mode, ReadMode::Tail));
            while !parser.step().unwrap() {}
            let (tail, native) = finish::<S>(&route, &path, parser, Some(base), |_| {});
            assert!(tail.publish(&native));
            route.save(false);
        }
    });
    let saved: u64 = walk(&route.path);
    println!("SKILL_COST {app} {name} saved_kb={}", saved / 1024);
}

/// The size of the saved state: every file beside the index.
fn walk(path: &Path) -> u64 {
    std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .flatten()
        .filter_map(|entry| entry.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

#[test]
#[ignore = "measuring only"]
fn skill_cost() {
    let (app, name) = (
        std::env::var("SKILL_APP").unwrap(),
        std::env::var("SKILL_SHAPE").unwrap(),
    );
    match app.as_str() {
        "claude" => run::<Claude>(&app, &name),
        "codex" => run::<Codex>(&app, &name),
        other => panic!("unknown app {other}"),
    }
}
