//! The git history: every line any commit added, plus each commit's author lines and message.
//! Read-only: it runs `git log` and nothing else.

use crate::Fail;
use crate::config::Config;
use crate::rules::Matcher;
use crate::scan::{self, Finding, Target};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};

const START: &str = "@@release-scrub-commit ";
const END: &str = "@@release-scrub-end";
/// The path findings in commit author lines and messages are filed under.
pub const COMMIT_PATH: &str = "(commit)";

/// Each distinct finding once, at the newest commit that has it, with a count; and the number of commits read.
pub fn scan(t: &Target, shown_path: &Path, cfg: &Config, m: &Matcher) -> Result<(Vec<Finding>, usize), Fail> {
    let not_repo = || Fail::cannot(format!("--history needs a git repository, and {} is not in one (or git is not installed)", shown_path.display()));
    let inside = Command::new("git")
        .arg("-C")
        .arg(&t.root)
        .args(["rev-parse", "--is-inside-work-tree"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| not_repo())?;
    if !inside.status.success() {
        return Err(not_repo());
    }

    let mut child = Command::new("git")
        .arg("-C")
        .arg(&t.root)
        .args([
            "-c",
            "core.quotepath=off",
            "log",
            "--all",
            "-p",
            "--relative",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            &format!("--format={START}%H%n%an <%ae>%n%cn <%ce>%n%B%n{END}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| Fail::cannot(format!("cannot run git: {}", scan::io_reason(&e))))?;
    let stdout = child.stdout.take().expect("stdout is piped");

    let mut found: Vec<Finding> = Vec::new();
    // For each finding: its index, and the last commit counted, so a value seen twice in one commit counts once.
    let mut seen: HashMap<String, (usize, String)> = HashMap::new();
    let mut add = |mut f: Finding, commit: &str| match seen.get_mut(&f.fingerprint) {
        Some((i, last)) => {
            if last != commit {
                found[*i].occurrences += 1;
                *last = commit.to_string();
            }
        }
        None => {
            f.commit = Some(commit.to_string());
            seen.insert(f.fingerprint.clone(), (found.len(), commit.to_string()));
            found.push(f);
        }
    };

    let mut commits = 0;
    let mut commit = String::new();
    let mut in_meta = false;
    let mut meta_line = 0;
    let mut path: Option<String> = None;
    let mut in_hunk = false;
    let mut line_no = 0;
    let mut pending_key: Option<Finding> = None;
    for raw in BufReader::new(stdout).split(b'\n') {
        let raw = raw.map_err(|e| Fail::cannot(format!("reading git log failed: {}", scan::io_reason(&e))))?;
        let text = String::from_utf8_lossy(&raw);
        let line = text.trim_end_matches('\r');
        if let Some(hash) = line.strip_prefix(START) {
            commit = hash.chars().take(7).collect();
            commits += 1;
            (in_meta, meta_line, path, in_hunk) = (true, 0, None, false);
            continue;
        }
        if in_meta {
            if line == END {
                in_meta = false;
            } else {
                meta_line += 1;
                for f in scan::scan_line(COMMIT_PATH, meta_line, line, m) {
                    add(f, &commit);
                }
            }
            continue;
        }
        if line.starts_with("diff --git ") {
            (path, in_hunk) = (None, false);
            continue;
        }
        if !in_hunk {
            if let Some(p) = line.strip_prefix("+++ ") {
                path = (p != "/dev/null").then(|| p.strip_prefix("b/").unwrap_or(p).to_string()).filter(|p| !cfg.skip.iter().any(|g| g.is_match(p)));
                if let Some(f) = path.as_deref().and_then(scan::sensitive_name) {
                    add(f, &commit);
                }
            }
            if !line.starts_with("@@ ") {
                continue;
            }
        }
        if let Some(rest) = line.strip_prefix("@@ ") {
            // "@@ -a,b +c,d @@": new lines count from c.
            line_no = rest.split_whitespace().find_map(|w| w.strip_prefix('+')).and_then(|w| w.split(',').next()?.parse().ok()).unwrap_or(1);
            in_hunk = true;
            continue;
        }
        let Some(p) = path.as_deref() else { continue };
        if let Some(added) = line.strip_prefix('+') {
            // A key header counts only when the next added line is a key body.
            if let Some(f) = pending_key.take()
                && scan::key_body(added)
            {
                add(f, &commit);
            }
            for f in scan::scan_line(p, line_no, added, m) {
                if f.rule == scan::PRIVATE_KEY {
                    pending_key = Some(f);
                } else {
                    add(f, &commit);
                }
            }
            line_no += 1;
        } else {
            pending_key = None;
            if line.starts_with(' ') {
                line_no += 1;
            }
        }
    }
    let status = child.wait().map_err(|e| Fail::cannot(format!("git log failed: {}", scan::io_reason(&e))))?;
    if !status.success() {
        return Err(Fail::cannot("git log failed: the history was not scanned"));
    }
    Ok((found, commits))
}
