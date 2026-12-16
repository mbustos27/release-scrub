//! Settings. Personal terms come only from the user config, which stays on this computer.
//! A project may carry its own release-scrub.toml for allow lists and skips, never personal terms.

use crate::{Fail, glob, scan::io_reason};
use regex::Regex;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const PROJECT_FILE: &str = "release-scrub.toml";
pub const ENV_VAR: &str = "RELEASE_SCRUB_CONFIG";

pub const TEMPLATE: &str = r#"# release-scrub user config. Keep this file out of every project: it lists what must not ship.

# Your name, user names, handles, street, anything that must never appear in a release.
# Matched without regard to case, as whole words. Example: ["Pat Example", "patx"]
personal_terms = []

# Also treat this computer's user name and the project's git user.name and user.email as personal terms.
include_os_username = true
include_git_identity = true

# Email addresses that may ship. * matches any run of characters.
# Always allowed: *@example.com, *@example.org, *@example.net, noreply@*, no-reply@*, *@users.noreply.github.com, git@github.com
allowed_emails = []

# User folder names that may ship in paths such as C:\Users\<name> or /home/<name>.
# Always allowed: Public, Default, and placeholder names such as user, username, yourname.
allowed_user_names = []

# Drive letters that may ship in paths, such as "C".
allowed_drives = []

# Paths to leave out, relative to the project, written like .gitignore lines: "docs/old/", "*.lock".
skip = []
"#;

const BUILTIN_EMAILS: &[&str] =
    &["*@example.com", "*@example.org", "*@example.net", "*.example", "noreply@*", "no-reply@*", "*@users.noreply.github.com", "git@github.com"];

const BUILTIN_USER_NAMES: &[&str] = &[
    "public",
    "default",
    "default user",
    "all users",
    "user",
    "username",
    "yourname",
    "your-name",
    "your_name",
    "you",
    "me",
    "name",
    "example",
    "runneradmin",
    "runner",
];

/// OS user names too generic to be personal.
const GENERIC_ACCOUNTS: &[&str] = &["user", "admin", "administrator", "root", "runner", "runneradmin", "vagrant", "ubuntu", "guest", "test", "dev"];

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    personal_terms: Vec<String>,
    include_os_username: Option<bool>,
    include_git_identity: Option<bool>,
    allowed_emails: Vec<String>,
    allowed_user_names: Vec<String>,
    allowed_drives: Vec<String>,
    skip: Vec<String>,
}

/// A personal term and where it came from, for the report ("personal term 1", "git user.email").
pub struct Term {
    pub label: String,
    pub text: String,
}

pub struct Config {
    pub terms: Vec<Term>,
    pub allowed_emails: Vec<Regex>,
    pub allowed_user_names: Vec<String>,
    pub allowed_drives: Vec<char>,
    pub skip: Vec<Regex>,
}

/// Where the user config is, and whether it was named explicitly (flag or environment) rather than the default.
pub fn user_config_path(flag: Option<&Path>) -> Option<(PathBuf, bool)> {
    if let Some(p) = flag {
        return Some((p.to_path_buf(), true));
    }
    if let Some(p) = std::env::var_os(ENV_VAR).filter(|v| !v.is_empty()) {
        return Some((PathBuf::from(p), true));
    }
    let dir = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
    }?;
    Some((dir.join("release-scrub").join("release-scrub.toml"), false))
}

fn read(path: &Path, what: &str) -> Result<FileConfig, Fail> {
    let text = std::fs::read_to_string(path).map_err(|e| Fail::cannot(format!("cannot read {what} {}: {}", path.display(), io_reason(&e))))?;
    toml::from_str(&text).map_err(|e| Fail::usage(format!("{what} {}: {}", path.display(), e.message())))
}

pub fn load(flag: Option<&Path>, root: &Path) -> Result<Config, Fail> {
    let user = match user_config_path(flag) {
        Some((p, _)) if p.is_file() => Some((read(&p, "user config")?, p)),
        Some((p, true)) => return Err(Fail::cannot(format!("user config not found: {}", p.display()))),
        _ => None,
    };
    let project_path = root.join(PROJECT_FILE);
    let project = if project_path.is_file() { Some(read(&project_path, "project config")?) } else { None };
    if project.as_ref().is_some_and(|p| !p.personal_terms.is_empty()) {
        let hint = match &user {
            Some((_, p)) => format!("move them to {}", p.display()),
            None => "move them to the user config (release-scrub init creates it)".to_string(),
        };
        return Err(Fail::usage(format!("the project's {PROJECT_FILE} lists personal_terms, and that file ships with the project: {hint}")));
    }

    let empty = FileConfig::default();
    let u = user.as_ref().map(|(c, _)| c).unwrap_or(&empty);
    let p = project.as_ref().unwrap_or(&empty);
    let include_os = p.include_os_username.or(u.include_os_username).unwrap_or(true);
    let include_git = p.include_git_identity.or(u.include_git_identity).unwrap_or(true);

    let mut terms: Vec<Term> = Vec::new();
    let mut add = |label: String, text: &str| {
        let text = text.trim();
        if text.chars().count() >= 2 && !terms.iter().any(|t| t.text.eq_ignore_ascii_case(text)) {
            terms.push(Term { label, text: text.to_string() });
        }
    };
    for (i, t) in u.personal_terms.iter().enumerate() {
        add(format!("personal term {}", i + 1), t);
    }
    if include_os {
        let name = std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default();
        if name.chars().count() >= 3 && !GENERIC_ACCOUNTS.contains(&name.to_lowercase().as_str()) {
            add("this computer's user name".into(), &name);
        }
    }
    if include_git {
        for key in ["user.name", "user.email"] {
            if let Some(v) = git_config(root, key) {
                add(format!("git {key}"), &v);
            }
        }
    }

    let both = |f: fn(&FileConfig) -> &Vec<String>| f(u).iter().chain(f(p).iter()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let allowed_emails = BUILTIN_EMAILS.iter().map(|s| s.to_string()).chain(both(|c| &c.allowed_emails)).map(|s| glob::text_glob(&s)).collect();
    let allowed_user_names = BUILTIN_USER_NAMES.iter().map(|s| s.to_string()).chain(both(|c| &c.allowed_user_names)).map(|s| s.to_lowercase()).collect();
    let mut allowed_drives = Vec::new();
    for d in both(|c| &c.allowed_drives) {
        let letter = d.trim_end_matches(['\\', '/']).trim_end_matches(':');
        let mut chars = letter.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) if c.is_ascii_alphabetic() => allowed_drives.push(c.to_ascii_uppercase()),
            _ => return Err(Fail::usage(format!("allowed_drives: \"{d}\" is not a drive letter (write \"C\" or \"C:\")"))),
        }
    }
    let skip = both(|c| &c.skip).map(|s| glob::path_glob(&s)).collect();
    Ok(Config { terms, allowed_emails, allowed_user_names, allowed_drives, skip })
}

fn git_config(root: &Path, key: &str) -> Option<String> {
    let out = Command::new("git").arg("-C").arg(root).args(["config", "--get", key]).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}
