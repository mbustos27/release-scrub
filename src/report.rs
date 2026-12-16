//! What a run prints: a text table or a JSON report. Neither ever holds the scanned folder's full path.

use crate::baseline::FILE_NAME;
use crate::history::COMMIT_PATH;
use crate::rules::RULES;
use crate::scan::{Finding, Outcome, Target};
use serde_json::json;

pub struct View<'a> {
    pub target: &'a Target,
    pub outcome: &'a Outcome,
    pub shown: &'a [&'a Finding],
    pub new: &'a [&'a Finding],
    pub accepted: usize,
    pub terms: usize,
    pub code: u8,
}

fn location(f: &Finding) -> String {
    let at = match (f.byte_offset, f.path.as_str()) {
        (Some(o), p) => format!("{p} (byte {o})"),
        (None, COMMIT_PATH) => format!("author or message, line {}", f.line),
        (None, p) if f.line == 0 => p.to_string(),
        (None, p) => format!("{p}:{}:{}", f.line, f.column),
    };
    match &f.commit {
        Some(c) => format!("commit {c}  {at}"),
        None => at,
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn text(v: &View) -> String {
    let o = v.outcome;
    let mut out = String::new();
    let rows: Vec<(String, &Finding)> = v.shown.iter().map(|f| (location(f), *f)).collect();
    let loc_w = rows.iter().map(|(l, _)| l.chars().count()).max().unwrap_or(0).min(70);
    let rule_w = rows.iter().map(|(_, f)| f.rule.len()).max().unwrap_or(0);
    for (loc, f) in &rows {
        let count = if f.occurrences > 1 {
            format!("  ({})", plural(f.occurrences, "time", if f.commit.is_some() { "commits" } else { "times" }))
        } else {
            String::new()
        };
        out += &format!("{loc:<loc_w$}  {:<6}  {:<rule_w$}  {}{count}\n", f.severity, f.rule, f.preview);
    }
    if !rows.is_empty() {
        out.push('\n');
    }

    let what = match o.mode {
        "git" => format!("{} git would include", plural(o.files_scanned, "file", "files")),
        "folder" => format!("{} in the folder", plural(o.files_scanned, "file", "files")),
        _ => format!("1 file ({})", v.target.label()),
    };
    let history = o.commits.map(|c| format!(" and {}", plural(c, "commit", "commits"))).unwrap_or_default();
    if v.new.is_empty() {
        out += &format!("No findings. Scanned {what}{history}.\n");
    } else {
        let count = |s: &str| v.new.iter().filter(|f| f.severity == s).count();
        out += &format!(
            "{}: {} high, {} medium, {} low. Scanned {what}{history}.\n",
            plural(v.new.len(), "finding", "findings"),
            count("high"),
            count("medium"),
            count("low")
        );
    }
    if v.accepted > 0 {
        out += &format!(
            "{} in {FILE_NAME}{}.\n",
            plural(v.accepted, "accepted finding", "accepted findings"),
            if v.shown.len() > v.new.len() { "" } else { " not shown (--show-accepted lists them)" }
        );
    }
    let not_scanned: Vec<String> = o.skipped.iter().map(|s| format!("{} ({})", s.path, s.reason)).collect();
    if !not_scanned.is_empty() {
        let more = if not_scanned.len() > 5 { format!(", and {} more", not_scanned.len() - 5) } else { String::new() };
        out += &format!("Not scanned: {}{more}.\n", not_scanned.iter().take(5).cloned().collect::<Vec<_>>().join(", "));
    }
    if o.unreadable() > 0 && v.new.is_empty() {
        out += &format!("{} could not be read, so the project is not reported as clean.\n", plural(o.unreadable(), "file", "files"));
    }
    if v.terms == 0 {
        out += "No personal terms are set: release-scrub init creates the user config.\n";
    }
    if !v.new.is_empty() {
        out += "release-scrub accept records these findings as meant to ship.\n";
    }
    out
}

pub fn json(v: &View) -> String {
    let o = v.outcome;
    let report = json!({
        "tool": "release-scrub",
        "version": env!("CARGO_PKG_VERSION"),
        "target": v.target.label(),
        "mode": o.mode,
        "files_scanned": o.files_scanned,
        "commits_scanned": o.commits,
        "personal_terms": v.terms,
        "findings": v.shown,
        "new_findings": v.new.len(),
        "accepted_findings": v.accepted,
        "not_scanned": o.skipped,
        "unreadable": o.unreadable(),
        "exit_code": v.code,
    });
    serde_json::to_string_pretty(&report).expect("plain data")
}

pub fn accepted(as_json: bool, added: usize, total: usize) {
    if as_json {
        println!("{}", json!({ "tool": "release-scrub", "baseline": FILE_NAME, "added": added, "accepted_total": total }));
    } else {
        println!("Accepted {} into {FILE_NAME} ({total} in all).", plural(added, "finding", "findings"));
    }
}

pub fn rules_table() -> String {
    let w = RULES.iter().map(|r| r.id.len()).max().unwrap_or(0);
    let mut out = String::new();
    for r in RULES {
        out += &format!("{:<w$}  {:<6}  {}\n", r.id, r.severity.as_str(), r.what);
    }
    out
}
