//! Which files a release would carry, and the findings in them.

use crate::rules::{self, Matcher};
use crate::{Fail, config::Config};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Folders a plain folder walk never enters: version control, build output, dependencies.
const WALK_SKIP_DIRS: &[&str] = &[".git", "target", "node_modules", ".venv", "__pycache__"];
const SECRET_EXTS: &[&str] = &["pem", "key", "p12", "pfx", "jks", "keystore", "ppk"];
const SECRET_NAMES: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".netrc", ".pgpass", ".git-credentials", "credentials.json"];

pub struct Target {
    /// The folder scanned, or the folder holding the one file scanned. Never printed: it may hold a user name.
    pub root: PathBuf,
    pub file: Option<String>,
}

impl Target {
    pub fn resolve(p: &Path) -> Result<Target, Fail> {
        let meta = std::fs::metadata(p).map_err(|e| Fail::cannot(format!("cannot read {}: {}", p.display(), io_reason(&e))))?;
        if meta.is_dir() {
            return Ok(Target { root: p.to_path_buf(), file: None });
        }
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let root = p.parent().filter(|d| !d.as_os_str().is_empty()).map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        Ok(Target { root, file: Some(name) })
    }

    /// How the report names what was scanned: "." for a folder, the name of a file.
    pub fn label(&self) -> &str {
        self.file.as_deref().unwrap_or(".")
    }
}

pub fn io_reason(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "not found".into(),
        std::io::ErrorKind::PermissionDenied => "access denied".into(),
        _ => e.to_string(),
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Finding {
    pub rule: &'static str,
    pub severity: &'static str,
    /// Relative to the scanned folder, with / separators. "(commit)" for a commit's author lines and message.
    pub path: String,
    /// 0 in a binary file.
    pub line: usize,
    pub column: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<usize>,
    /// The newest commit that added it, for a finding only the git history holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// How many times the same value appears (in a binary file, or across commits).
    pub occurrences: usize,
    pub preview: String,
    pub fingerprint: String,
}

#[derive(Serialize, Clone)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
    #[serde(skip)]
    pub unreadable: bool,
}

pub struct Outcome {
    /// "git" (the files git would include), "folder" (every file) or "file".
    pub mode: &'static str,
    pub files_scanned: usize,
    pub skipped: Vec<Skipped>,
    pub findings: Vec<Finding>,
    pub commits: Option<usize>,
}

impl Outcome {
    pub fn unreadable(&self) -> usize {
        self.skipped.iter().filter(|s| s.unreadable).count()
    }
}

pub fn fingerprint(rule: &str, path: &str, value: &str) -> String {
    let mut h = Sha256::new();
    for part in [rule, path, value] {
        h.update(part.as_bytes());
        h.update([0u8]);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn finding(rule: &'static str, path: &str, line: usize, column: usize, value: &str, preview: String) -> Finding {
    Finding {
        rule,
        severity: rules::severity_of(rule).as_str(),
        path: path.to_string(),
        line,
        column,
        byte_offset: None,
        commit: None,
        occurrences: 1,
        preview,
        fingerprint: fingerprint(rule, path, value),
    }
}

/// A file whose name says it holds secrets (.env, a private key), whatever is in it.
pub fn sensitive_name(rel: &str) -> Option<Finding> {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_lowercase();
    let env = name == ".env" || name.strip_prefix(".env.").is_some_and(|rest| !matches!(rest, "example" | "sample" | "template" | "dist" | "defaults"));
    let ext = name.rsplit_once('.').is_some_and(|(stem, e)| !stem.is_empty() && SECRET_EXTS.contains(&e));
    (env || ext || SECRET_NAMES.contains(&name.as_str())).then(|| finding("file.sensitive-name", rel, 0, 0, "", format!("file named {name}")))
}

fn git_files(root: &Path) -> Option<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "core.quotepath=off", "ls-files", "-z", "--cached", "--others", "--exclude-standard"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut v: Vec<String> = out.stdout.split(|b| *b == 0).filter(|s| !s.is_empty()).map(|s| String::from_utf8_lossy(s).into_owned()).collect();
    v.sort();
    v.dedup();
    Some(v)
}

fn walk(dir: &Path, rel: &str, out: &mut Vec<String>, skipped: &mut Vec<Skipped>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            let path = if rel.is_empty() { ".".to_string() } else { rel.to_string() };
            skipped.push(Skipped { path, reason: format!("folder could not be read: {}", io_reason(&e)), unreadable: true });
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(kind) = entry.file_type() else { continue };
        let child = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
        if kind.is_dir() {
            if !WALK_SKIP_DIRS.contains(&name.as_str()) {
                walk(&entry.path(), &child, out, skipped);
            }
        } else if kind.is_file() {
            out.push(child);
        }
    }
}

pub fn scan_target(t: &Target, cfg: &Config, m: &Matcher, all_files: bool) -> Outcome {
    let mut skipped = Vec::new();
    let (files, mode) = match &t.file {
        Some(f) => (vec![f.clone()], "file"),
        None => match (!all_files).then(|| git_files(&t.root)).flatten() {
            Some(v) => (v, "git"),
            None => {
                let mut v = Vec::new();
                walk(&t.root, "", &mut v, &mut skipped);
                v.sort();
                (v, "folder")
            }
        },
    };

    let mut findings = Vec::new();
    let mut scanned = 0;
    for rel in files {
        // A file named on the command line is scanned even if a skip pattern covers it.
        if t.file.is_none() && cfg.skip.iter().any(|g| g.is_match(&rel)) {
            continue;
        }
        let full = t.root.join(&rel);
        let meta = match std::fs::metadata(&full) {
            Ok(meta) => meta,
            // Listed by git but deleted from the folder: it would not ship.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                skipped.push(Skipped { path: rel, reason: format!("could not be read: {}", io_reason(&e)), unreadable: true });
                continue;
            }
        };
        if !meta.is_file() {
            continue;
        }
        findings.extend(sensitive_name(&rel));
        if meta.len() > MAX_BYTES {
            skipped.push(Skipped { path: rel, reason: "larger than 64 MB".into(), unreadable: false });
            continue;
        }
        match std::fs::read(&full) {
            Ok(bytes) => {
                scanned += 1;
                findings.extend(scan_bytes(&rel, &bytes, m));
            }
            Err(e) => skipped.push(Skipped { path: rel, reason: format!("could not be read: {}", io_reason(&e)), unreadable: true }),
        }
    }
    Outcome { mode, files_scanned: scanned, skipped, findings, commits: None }
}

pub const PRIVATE_KEY: &str = "secret.private-key";

/// A line of a PEM key body. A "BEGIN PRIVATE KEY" line with no body after it is a PEM parser, not a key.
pub fn key_body(line: &str) -> bool {
    let t = line.trim().trim_start_matches('+');
    t.len() >= 40 && t.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
}

/// Findings in one line of text.
pub fn scan_line(path: &str, line_no: usize, line: &str, m: &Matcher) -> Vec<Finding> {
    m.scan(line, false).into_iter().map(|h| finding(h.rule, path, line_no, line[..h.start].chars().count() + 1, &h.value, h.preview)).collect()
}

pub fn scan_bytes(rel: &str, bytes: &[u8], m: &Matcher) -> Vec<Finding> {
    let binary = bytes.iter().take(8000).any(|b| *b == 0);
    if !binary {
        let text = String::from_utf8_lossy(bytes);
        let lines: Vec<&str> = text.lines().collect();
        return lines
            .iter()
            .enumerate()
            .flat_map(|(i, line)| scan_line(rel, i + 1, line, m))
            .filter(|f| f.rule != PRIVATE_KEY || lines.get(f.line).is_some_and(|next| key_body(next)))
            .collect();
    }
    // A binary file: look in its readable strings, and report each value once with a count.
    let mut out: Vec<Finding> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let runs = printable_runs(bytes);
    for (k, (offset, text, width)) in runs.iter().enumerate() {
        let (offset, width) = (*offset, *width);
        for h in m.scan(text, true) {
            if h.rule == PRIVATE_KEY && !runs.get(k + 1).is_some_and(|(_, next, _)| key_body(next)) {
                continue;
            }
            let mut f = finding(h.rule, rel, 0, 0, &h.value, h.preview);
            match seen.get(&f.fingerprint) {
                Some(&i) => out[i].occurrences += 1,
                None => {
                    f.byte_offset = Some(offset + h.start * width);
                    seen.insert(f.fingerprint.clone(), out.len());
                    out.push(f);
                }
            }
        }
    }
    out
}

/// Runs of at least 6 printable characters, as ASCII and as UTF-16LE: (byte offset, text, bytes per character).
fn printable_runs(b: &[u8]) -> Vec<(usize, String, usize)> {
    let ok = |c: u8| (0x20..0x7f).contains(&c) || c == b'\t';
    let mut runs = Vec::new();
    let mut start = None;
    for (i, &c) in b.iter().enumerate() {
        if ok(c) {
            start.get_or_insert(i);
        } else if let Some(s) = start.take()
            && i - s >= 6
        {
            runs.push((s, String::from_utf8_lossy(&b[s..i]).into_owned(), 1));
        }
    }
    if let Some(s) = start
        && b.len() - s >= 6
    {
        runs.push((s, String::from_utf8_lossy(&b[s..]).into_owned(), 1));
    }
    for align in 0..2 {
        let mut start = None;
        let mut buf = String::new();
        let mut i = align;
        while i + 1 < b.len() {
            if b[i + 1] == 0 && ok(b[i]) {
                start.get_or_insert(i);
                buf.push(b[i] as char);
            } else {
                if let Some(s) = start.take()
                    && buf.len() >= 6
                {
                    runs.push((s, std::mem::take(&mut buf), 2));
                }
                buf.clear();
            }
            i += 2;
        }
        if let Some(s) = start
            && buf.len() >= 6
        {
            runs.push((s, buf, 2));
        }
    }
    runs
}
