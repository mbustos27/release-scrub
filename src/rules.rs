//! The rules, and the matcher that applies them to one line of text (or one string pulled out of a binary file).
//! Every hit carries a preview that never shows a whole secret, user name, email or personal term.

use crate::config::Config;
use regex::{Captures, Regex};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }
}

pub struct RuleInfo {
    pub id: &'static str,
    pub severity: Severity,
    pub what: &'static str,
}

/// Listed in priority order: where two hits overlap, the earlier rule wins.
pub const RULES: &[RuleInfo] = &[
    RuleInfo { id: "secret.private-key", severity: Severity::High, what: "a PEM private key block" },
    RuleInfo { id: "secret.aws-access-key", severity: Severity::High, what: "an AWS access key id (AKIA..., ASIA...)" },
    RuleInfo { id: "secret.github-token", severity: Severity::High, what: "a GitHub token (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_)" },
    RuleInfo { id: "secret.anthropic-key", severity: Severity::High, what: "an Anthropic API key (sk-ant-...)" },
    RuleInfo { id: "secret.openai-key", severity: Severity::High, what: "an OpenAI API key (sk-...)" },
    RuleInfo { id: "secret.slack-token", severity: Severity::High, what: "a Slack token (xoxb-, xoxp-, ...)" },
    RuleInfo { id: "secret.stripe-key", severity: Severity::High, what: "a Stripe live key (sk_live_, rk_live_)" },
    RuleInfo { id: "secret.google-api-key", severity: Severity::High, what: "a Google API key (AIza...)" },
    RuleInfo { id: "secret.npm-token", severity: Severity::High, what: "an npm access token (npm_...)" },
    RuleInfo { id: "secret.tavily-key", severity: Severity::High, what: "a Tavily API key (tvly-...)" },
    RuleInfo { id: "secret.jwt", severity: Severity::High, what: "a JSON web token (eyJ...eyJ...)" },
    RuleInfo { id: "secret.url-credentials", severity: Severity::High, what: "a user name and password inside a URL (scheme://user:pass@host)" },
    RuleInfo { id: "secret.assignment", severity: Severity::High, what: "a quoted value given to a name like api_key, token, secret or password" },
    RuleInfo { id: "file.sensitive-name", severity: Severity::High, what: "a file that usually holds secrets: .env, *.pem, *.key, *.pfx, id_rsa, .netrc, ..." },
    RuleInfo { id: "path.user-home", severity: Severity::Medium, what: "a user folder with its name: C:\\Users\\<name>, /home/<name>, /Users/<name>" },
    RuleInfo { id: "personal.term", severity: Severity::Medium, what: "a personal term from the user config, this computer's user name, or the git identity" },
    RuleInfo { id: "pii.email", severity: Severity::Medium, what: "an email address not on the allow list" },
    RuleInfo { id: "path.drive-letter", severity: Severity::Low, what: "a hard-coded drive letter in a path (D:\\, E:/)" },
];

pub fn severity_of(id: &str) -> Severity {
    RULES.iter().find(|r| r.id == id).map(|r| r.severity).unwrap_or(Severity::High)
}

fn rank(id: &str) -> usize {
    RULES.iter().position(|r| r.id == id).unwrap_or(0)
}

const TOKENS: &[(&str, &str)] = &[
    ("secret.private-key", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
    ("secret.aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("secret.github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})\b"),
    ("secret.anthropic-key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    ("secret.openai-key", r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}"),
    ("secret.slack-token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("secret.stripe-key", r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
    ("secret.google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}"),
    ("secret.npm-token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("secret.tavily-key", r"\btvly-[A-Za-z0-9_\-]{20,}"),
    ("secret.jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
];

/// Values that are plainly placeholders, not secrets.
const PLACEHOLDERS: &[&str] = &[
    "example",
    "changeme",
    "change_me",
    "change-me",
    "your",
    "xxx",
    "placeholder",
    "dummy",
    "sample",
    "redacted",
    "<",
    ">",
    "${",
    "{{",
    "***",
    "...",
    "todo",
    "fixme",
    "replace",
    "insert",
    "fake",
    "test",
    "notreal",
    "not-a-real",
];

/// Address "top-level domains" that are really file extensions (icon@2x.png).
const FILE_EXTS: &[&str] = &["png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "js", "mjs", "css", "ts", "json", "md", "rs", "py", "html"];

pub struct Hit {
    pub rule: &'static str,
    pub start: usize,
    pub end: usize,
    /// What the fingerprint is made of. Never printed.
    pub value: String,
    /// What the report shows.
    pub preview: String,
    rank: usize,
}

pub struct Matcher {
    tokens: Vec<(&'static str, Regex)>,
    assignment: Regex,
    url_credentials: Regex,
    user_home: Regex,
    placeholder_home: Regex,
    drive: Regex,
    email: Regex,
    terms: Vec<(String, Regex)>,
    allowed_emails: Vec<Regex>,
    allowed_user_names: Vec<String>,
    allowed_drives: Vec<char>,
}

/// The first `n` characters of `s`.
fn head(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// The first character and stars: enough to recognise, not enough to read.
fn mask(s: &str) -> String {
    format!("{}***", head(s, 1))
}

fn looks_like_secret(v: &str) -> bool {
    let lower = v.to_lowercase();
    v.chars().count() >= 8
        && !v.chars().any(char::is_whitespace)
        && !v.starts_with(['$', '%'])
        && !lower.starts_with("env:")
        && !PLACEHOLDERS.iter().any(|p| lower.contains(p))
        && (v.chars().any(|c| c.is_ascii_digit()) || (v.chars().any(|c| c.is_uppercase()) && v.chars().any(|c| c.is_lowercase())))
        && v.chars().collect::<std::collections::HashSet<_>>().len() > 3
}

/// Runs a pattern that may consume one character before its match, so neighbouring matches are not missed.
fn each_capture<'t>(re: &Regex, text: &'t str, mut f: impl FnMut(&Captures<'t>)) {
    let mut pos = 0;
    while pos <= text.len() {
        let Some(c) = re.captures_at(text, pos) else { break };
        let next = c.get(1).map(|m| m.end()).unwrap_or(c.get(0).unwrap().end());
        f(&c);
        pos = if next > pos { next } else { pos + text[pos..].chars().next().map(char::len_utf8).unwrap_or(1) };
    }
}

impl Matcher {
    pub fn new(cfg: &Config) -> Matcher {
        let re = |p: &str| Regex::new(p).expect("built-in pattern");
        Matcher {
            tokens: TOKENS.iter().map(|(id, p)| (*id, re(p))).collect(),
            assignment: re(
                r#"(?i)\b([a-z0-9_.-]*(?:api[_-]?key|secret|token|passwd|password|pwd|client[_-]?secret|access[_-]?key|auth[_-]?key)[a-z0-9_.-]*)["']?\s*[:=]\s*["']([^"'\s]{8,})["']"#,
            ),
            url_credentials: re(r#"\b([a-zA-Z][a-zA-Z0-9+.-]*)://([^/\s:@"'<>]+):([^/\s@"'<>]+)@"#),
            user_home: re(r#"(?i)(?:^|[\s"'=(,\[{<>`/])((?:[a-z]:)?[\\/]{1,2}(?:users|home|documents and settings)[\\/]+([^\\/\s"'<>|:*?%$\{\}\[\]()`,;]+))"#),
            placeholder_home: re(r"(?i)(?:[a-z]:)?[\\/]{1,2}(?:users|home)[\\/]+(?:<[^>]*>|%[^%]*%|\$\{?[A-Za-z_:]+\}?|\{[^}]*\}|[^\\/\s*]{0,2}\*+)"),
            drive: re(r"(?:^|[^A-Za-z0-9_])([A-Za-z]):([\\/])"),
            email: re(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24}\b"),
            terms: cfg
                .terms
                .iter()
                .map(|t| (t.label.clone(), re(&format!(r"(?i)(?:^|[^\p{{L}}\p{{N}}_])({})(?:$|[^\p{{L}}\p{{N}}_])", regex::escape(&t.text)))))
                .collect(),
            allowed_emails: cfg.allowed_emails.clone(),
            allowed_user_names: cfg.allowed_user_names.clone(),
            allowed_drives: cfg.allowed_drives.clone(),
        }
    }

    /// The hits in one line. In a binary file only the rules that mean something there are run
    /// (tokens, user folders, personal terms); drive letters and emails in compiled code are mostly noise.
    pub fn scan(&self, text: &str, binary: bool) -> Vec<Hit> {
        let mut hits: Vec<Hit> = Vec::new();
        let mut push = |rule: &'static str, start: usize, end: usize, value: String, preview: String| {
            hits.push(Hit { rule, start, end, value, preview, rank: rank(rule) })
        };

        for (id, re) in &self.tokens {
            for m in re.find_iter(text) {
                let v = m.as_str();
                let preview = if *id == "secret.private-key" { v.to_string() } else { format!("{}… ({} chars)", head(v, 4), v.chars().count()) };
                push(id, m.start(), m.end(), v.to_string(), preview);
            }
        }
        if !binary {
            for c in self.assignment.captures_iter(text) {
                let (all, key, val) = (c.get(0).unwrap(), &c[1], &c[2]);
                if looks_like_secret(val) {
                    let preview = format!("{key} = {}… ({} chars)", head(val, 2), val.chars().count());
                    push("secret.assignment", all.start(), all.end(), val.to_string(), preview);
                }
            }
            for c in self.url_credentials.captures_iter(text) {
                let (all, scheme, user, pass) = (c.get(0).unwrap(), &c[1], &c[2], &c[3]);
                let lower = pass.to_lowercase();
                if PLACEHOLDERS.iter().any(|p| lower.contains(p)) || ["password", "pass", "secret", "token"].contains(&lower.as_str()) {
                    continue;
                }
                push("secret.url-credentials", all.start(), all.end(), all.as_str().to_string(), format!("{scheme}://{}:***@", mask(user)));
            }
        }
        // A user folder that is allowed or a placeholder (C:\Users\Public, C:\Users\<name>, /home/$USER) is fine as a whole:
        // its drive letter is not reported either.
        let mut quiet: Vec<(usize, usize)> = self.placeholder_home.find_iter(text).map(|m| (m.start(), m.end())).collect();
        each_capture(&self.user_home, text, |c| {
            let (path, name) = (c.get(1).unwrap(), c.get(2).unwrap());
            let trimmed = name.as_str().trim_end_matches('.');
            let placeholder = quiet.iter().any(|&(a, b)| path.start() < b && a < name.end());
            if placeholder || trimmed.is_empty() || self.allowed_user_names.contains(&trimmed.to_lowercase()) {
                quiet.push((path.start(), name.end()));
                return;
            }
            let preview = format!("{}{}", &text[path.start()..name.start()], mask(trimmed));
            push("path.user-home", path.start(), name.start() + trimmed.len(), trimmed.to_lowercase(), preview);
        });
        for (label, re) in &self.terms {
            each_capture(re, text, |c| {
                let m = c.get(1).unwrap();
                push("personal.term", m.start(), m.end(), m.as_str().to_lowercase(), format!("{label} ({})", mask(m.as_str())));
            });
        }
        if !binary {
            for m in self.email.find_iter(text) {
                let v = m.as_str();
                let tld = v.rsplit('.').next().unwrap_or("").to_lowercase();
                if FILE_EXTS.contains(&tld.as_str()) || self.allowed_emails.iter().any(|g| g.is_match(v)) {
                    continue;
                }
                let (local, domain) = v.split_once('@').unwrap_or((v, ""));
                push("pii.email", m.start(), m.end(), v.to_lowercase(), format!("{}@{domain}", mask(local)));
            }
            each_capture(&self.drive, text, |c| {
                let (letter, sep) = (c.get(1).unwrap(), c.get(2).unwrap());
                let l = letter.as_str().chars().next().unwrap().to_ascii_uppercase();
                // "x://" is a URL scheme, not a drive.
                let in_quiet = quiet.iter().any(|&(a, b)| letter.start() < b && a < sep.end());
                if (sep.as_str() == "/" && text[sep.end()..].starts_with('/')) || self.allowed_drives.contains(&l) || in_quiet {
                    return;
                }
                push("path.drive-letter", letter.start(), sep.end(), l.to_string(), format!("{l}:{}", sep.as_str()));
            });
        }

        // Where hits overlap, keep the higher-priority rule (a token inside an assignment, a user folder inside a drive path).
        hits.sort_by_key(|h| (h.rank, h.start));
        let mut kept: Vec<Hit> = Vec::new();
        for h in hits {
            if !kept.iter().any(|k| h.start < k.end && k.start < h.end) {
                kept.push(h);
            }
        }
        kept.sort_by_key(|h| h.start);
        kept
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Term;

    fn matcher(terms: &[&str]) -> Matcher {
        let cfg = Config {
            terms: terms.iter().enumerate().map(|(i, t)| Term { label: format!("personal term {}", i + 1), text: t.to_string() }).collect(),
            allowed_emails: vec![crate::glob::text_glob("*@example.com")],
            allowed_user_names: vec!["public".into()],
            allowed_drives: vec![],
            skip: vec![],
        };
        Matcher::new(&cfg)
    }

    fn rules(m: &Matcher, line: &str) -> Vec<&'static str> {
        m.scan(line, false).iter().map(|h| h.rule).collect()
    }

    #[test]
    fn user_folder_wins_over_drive_and_is_masked() {
        let m = matcher(&[]);
        let line = format!(r"cd {}:\Users\{}\Dev", "C", "pat");
        let hits = m.scan(&line, false);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "path.user-home");
        assert_eq!(hits[0].preview, r"C:\Users\p***");
    }

    #[test]
    fn web_addresses_are_not_paths() {
        let m = matcher(&[]);
        assert!(rules(&m, "see https://api.github.com/users/octocat and s3://bucket/x").is_empty());
        assert!(rules(&m, r"C:\Users\Public\Desktop and C:\Users\<name>\x and /home/$USER/x and %USERPROFILE% and C:\Users\p***").is_empty());
        assert_eq!(rules(&m, r"C:\Users\Public\Desktop and D:\Games"), vec!["path.drive-letter"]);
    }

    #[test]
    fn terms_match_whole_words_and_neighbours() {
        let m = matcher(&["pat"]);
        assert_eq!(rules(&m, "pat pat, Pat"), vec!["personal.term"; 3]);
        assert!(rules(&m, "pattern spat").is_empty());
    }

    #[test]
    fn placeholders_are_not_secrets() {
        let m = matcher(&[]);
        assert!(rules(&m, r#"api_key = "your-api-key-here""#).is_empty());
        assert!(rules(&m, r#"token = "${TOKEN}""#).is_empty());
        assert_eq!(rules(&m, r#"api_key = "q8Fz2LmP0aRt""#), vec!["secret.assignment"]);
        assert!(rules(&m, "postgres://user:password@localhost/db").is_empty());
    }

    #[test]
    fn emails_respect_the_allow_list() {
        let m = matcher(&[]);
        assert!(rules(&m, "mail a@example.com or see icon@2x.png").is_empty());
        assert_eq!(rules(&m, "mail pat.someone@mail.test.org"), vec!["pii.email"]);
    }
}
