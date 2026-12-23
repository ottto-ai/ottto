//! Apply marked bodies per file. A missing answer can precede or follow the write.

use super::*;
use window_upload::{Refusal, Reply};

pub(super) enum Turn {
    Http(u16),
    StopAfterSwap,
    LoseBefore,
    LoseAfter,
    Refuse(Refusal),
    Words(Vec<&'static str>),
}

impl Server {
    pub(super) fn receive(&mut self, bytes: &[u8], attempts: u32) -> anyhow::Result<Reply> {
        let raw: Value = serde_json::from_slice(bytes)?;
        let body = window_upload::tests::recount::decode(&raw);
        let cut = body["replaces_from"].as_str();
        let units = body["units"].as_array().unwrap();
        let turn = if cut.is_some() {
            assert_eq!(attempts, 1);
            assert_eq!(raw["counting_version"], TYPE_RULES);
            assert!(raw["names"].is_array());
            assert!(bytes.len() <= 512_000 && units.len() <= 500);
            self.marked.push(body.clone());
            self.next.take()
        } else {
            assert_eq!(attempts, 2);
            assert!(body.get("replaces_from").is_none());
            self.posts.extend(units.iter().cloned());
            None
        };
        let mut replies = match turn {
            Some(Turn::Http(status)) => {
                return window_upload::tests::recount::rejected(bytes, status, attempts)
            }
            Some(Turn::StopAfterSwap) => {
                window_upload::tests::recount::CRASH_AT.set(Some("manifest"));
                vec!["stored"; units.len()]
            }
            Some(Turn::LoseBefore) => anyhow::bail!("no answer"),
            Some(Turn::Refuse(reason)) => return Ok(Reply::Refused(reason)),
            Some(Turn::Words(ref words)) => words.clone(),
            _ => vec!["stored"; units.len()],
        };
        if replies.len() != units.len()
            || replies.iter().any(|word| {
                !matches!(
                    *word,
                    "stored"
                        | "replaced"
                        | "duplicate"
                        | "stale"
                        | "expired"
                        | "invalid"
                        | "not_applied"
                )
            })
        {
            return Ok(Reply::Answers(
                replies.into_iter().map(String::from).collect(),
            ));
        }
        let mut groups = BTreeMap::<&str, Vec<usize>>::new();
        for (i, unit) in units.iter().enumerate() {
            if let Some(word) = self.pieces.pop_front() {
                assert!(cut.is_none());
                replies[i] = word;
                continue;
            }
            let key = unit["file_key"].as_str().unwrap();
            groups.entry(key).or_default().push(i);
        }
        let earliest = midnight(self.day - 13).date().to_string();
        for (key, group) in groups {
            let (generation, served) =
                if self.first_key.get_or_insert_with(|| key.into()).as_str() == key {
                    (&mut self.generation, &mut self.served)
                } else {
                    let other = self.others.entry(key.into()).or_default();
                    (&mut other.0, &mut other.1)
                };
            let mut days = BTreeMap::<&str, Value>::new();
            let next = units[group[0]]["generation"].as_u64().unwrap();
            for &i in &group {
                let unit = &units[i];
                let day = unit["day"].as_str().unwrap();
                assert_eq!(unit["generation"], next);
                if unit["start_offset"] != 0 {
                    assert!(cut.is_some());
                    replies[i] = "invalid";
                } else if cut.is_some() && day < earliest.as_str() {
                    replies[i] = "expired";
                } else if next < *generation
                    || (next == *generation
                        && served
                            .get(day)
                            .is_some_and(|u| u["revision"].as_u64() > unit["revision"].as_u64()))
                {
                    replies[i] = "stale";
                }
                if unit["piece"] == 0 {
                    days.insert(day, unit.clone());
                } else {
                    let first = days.get_mut(day).unwrap();
                    first["rows"]
                        .as_array_mut()
                        .unwrap()
                        .extend(unit["rows"].as_array().unwrap().iter().cloned());
                }
            }
            if cut.is_some()
                && group
                    .iter()
                    .any(|&i| matches!(replies[i], "stale" | "invalid" | "not_applied"))
            {
                for i in group {
                    if matches!(replies[i], "stored" | "duplicate" | "replaced") {
                        replies[i] = "not_applied";
                    }
                }
                continue;
            }
            for (day, unit) in days {
                let answer = group.iter().find(|&&i| units[i]["day"] == day).unwrap();
                if matches!(replies[*answer], "expired" | "stale") {
                    continue;
                }
                assert_eq!(
                    unit["pieces"],
                    group.iter().filter(|&&i| units[i]["day"] == day).count()
                );
                if next > *generation {
                    served.retain(|old, _| {
                        cut.is_some_and(|cut| old.as_str() < cut.max(earliest.as_str()))
                    });
                    *generation = next;
                }
                served.insert(day.into(), unit);
            }
        }
        if matches!(turn, Some(Turn::LoseAfter)) {
            anyhow::bail!("answer lost");
        }
        Ok(Reply::Answers(
            replies.into_iter().map(String::from).collect(),
        ))
    }
}
