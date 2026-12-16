//! Accepted findings, kept in the project as fingerprints: a hash of rule, path and value. The value itself is never stored.

use crate::Fail;
use crate::scan::{Finding, io_reason};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const FILE_NAME: &str = ".release-scrub-baseline.json";

#[derive(Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub accepted: Vec<Entry>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Entry {
    pub rule: String,
    pub path: String,
    pub fingerprint: String,
}

impl Baseline {
    pub fn contains(&self, fingerprint: &str) -> bool {
        self.accepted.iter().any(|e| e.fingerprint == fingerprint)
    }

    /// Adds the findings not yet accepted; returns how many were added.
    pub fn add(&mut self, findings: &[Finding]) -> usize {
        let before = self.accepted.len();
        for f in findings {
            if !self.contains(&f.fingerprint) {
                self.accepted.push(Entry { rule: f.rule.to_string(), path: f.path.clone(), fingerprint: f.fingerprint.clone() });
            }
        }
        self.accepted.sort_by(|a, b| (&a.path, &a.rule, &a.fingerprint).cmp(&(&b.path, &b.rule, &b.fingerprint)));
        self.accepted.len() - before
    }
}

pub fn load(path: &Path) -> Result<Baseline, Fail> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| Fail::cannot(format!("{FILE_NAME} could not be read: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Baseline { version: 1, accepted: Vec::new() }),
        Err(e) => Err(Fail::cannot(format!("{FILE_NAME} could not be read: {}", io_reason(&e)))),
    }
}

pub fn save(path: &Path, b: &Baseline) -> Result<(), Fail> {
    let text = serde_json::to_string_pretty(b).expect("plain data") + "\n";
    std::fs::write(path, text).map_err(|e| Fail::cannot(format!("{FILE_NAME} could not be written: {}", io_reason(&e))))
}
