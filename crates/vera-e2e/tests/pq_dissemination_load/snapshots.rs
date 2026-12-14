//! Read the node resource snapshots that `vera_resource_diagnostics=debug` logs
//! every 30 seconds, keeping the network and message counters.

use std::{collections::BTreeMap, path::Path};

/// One snapshot: the node's finalized height and its counters summed over peers.
#[derive(Clone, Debug)]
pub(super) struct Snapshot {
    pub(super) process: u32,
    pub(super) height: u64,
    pub(super) counters: BTreeMap<String, f64>,
}

const MARK: &str = "node resource snapshot";
const KEPT: [&str; 6] = [
    "bandwidth",
    "storage_write_bytes",
    "nullifications_total",
    "outbound_messages",
    "messages_sent",
    "messages_received",
];

pub(super) fn read(log: &Path) -> Vec<Snapshot> {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let mut snapshots = Vec::new();
    let mut event: Option<String> = None;
    for line in text.lines() {
        let line = strip_ansi(line);
        if starts_event(&line) {
            if let Some(done) = event.take() {
                snapshots.extend(parse(&done));
            }
            if line.contains(MARK) || line.contains("runtime_metrics=") {
                event = Some(String::new());
            }
        }
        if let Some(event) = event.as_mut() {
            event.push_str(&line);
            event.push('\n');
        }
    }
    snapshots.extend(event.as_deref().and_then(parse));
    snapshots
}

fn parse(event: &str) -> Option<Snapshot> {
    if !event.contains(MARK) {
        return None;
    }
    let field = |name: &str| -> Option<u64> {
        let start = event.find(&format!("{name}="))? + name.len() + 1;
        let digits: String = event[start..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().ok()
    };
    let mut counters = BTreeMap::new();
    for line in event.lines() {
        let line = line.trim();
        let line = line.strip_prefix("runtime_metrics=").unwrap_or(line);
        if line.starts_with('#') {
            continue;
        }
        let Some((series, value)) = line.rsplit_once(' ') else {
            continue;
        };
        let Ok(value) = value.parse::<f64>() else {
            continue;
        };
        let (name, labels) = series.split_once('{').unwrap_or((series, ""));
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
            || !KEPT.iter().any(|kept| name.contains(kept))
        {
            continue;
        }
        let labels: Vec<_> = labels
            .trim_end_matches('}')
            .split(',')
            .filter(|label| !label.is_empty() && !label.starts_with("peer="))
            .collect();
        let key = if labels.is_empty() {
            name.to_owned()
        } else {
            format!("{name}{{{}}}", labels.join(","))
        };
        *counters.entry(key).or_insert(0.0) += value;
    }
    Some(Snapshot {
        process: u32::try_from(field("process_id")?).ok()?,
        height: field("durable_height")?,
        counters,
    })
}

/// Counter growth per finalized block between the last two snapshots of one
/// process taken at or after `from_height`.
pub(super) fn per_block(
    snapshots: &[Snapshot],
    from_height: u64,
    to_height: u64,
) -> Option<(u64, BTreeMap<String, f64>)> {
    let window: Vec<_> = snapshots
        .iter()
        .filter(|snapshot| (from_height..=to_height).contains(&snapshot.height))
        .collect();
    let last = *window.last()?;
    let first = *window
        .iter()
        .find(|snapshot| snapshot.process == last.process)?;
    let blocks = last
        .height
        .checked_sub(first.height)
        .filter(|blocks| *blocks > 0)?;
    let deltas = last
        .counters
        .iter()
        .map(|(key, value)| {
            let before = first.counters.get(key).copied().unwrap_or(0.0);
            (key.clone(), (value - before) / blocks as f64)
        })
        .collect();
    Some((blocks, deltas))
}

fn starts_event(line: &str) -> bool {
    let bytes = line.as_bytes();
    bytes.len() > 10 && bytes[..4].iter().all(u8::is_ascii_digit) && bytes[4] == b'-'
}

fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}
