//! End-to-end checks through the built program, on throwaway fixture folders.
//! Fixture secrets and paths are assembled at run time, so this file itself holds none of them.

use std::path::{Path, PathBuf};
use std::process::Command;

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn run(args: &[&str]) -> Run {
    let o = Command::new(env!("CARGO_BIN_EXE_release-scrub")).args(args).env_remove("RELEASE_SCRUB_CONFIG").output().expect("program runs");
    Run { code: o.status.code().unwrap_or(-1), out: String::from_utf8_lossy(&o.stdout).into_owned(), err: String::from_utf8_lossy(&o.stderr).into_owned() }
}

/// A user config with no implicit terms, so the PC running the tests cannot change the results.
fn config(dir: &Path, terms: &[&str]) -> PathBuf {
    let p = dir.join("user.toml");
    let list = terms.iter().map(|t| format!("\"{t}\"")).collect::<Vec<_>>().join(", ");
    std::fs::write(&p, format!("personal_terms = [{list}]\ninclude_os_username = false\ninclude_git_identity = false\n")).unwrap();
    p
}

fn fake_github_token() -> String {
    format!("{}_{}", "ghp", "aB3".repeat(12))
}
fn fake_aws_key() -> String {
    format!("{}{}", "AKIA", "Z7Q2W8E4R6T1Y9U3")
}
fn fake_user_path() -> String {
    format!(r"{}:\{}\{}\Dev\tool", "C", "Users", "pat-tester")
}
fn fake_drive_path() -> String {
    format!(r"{}:\Games\saves", "E")
}

/// A project with one fake secret, one user folder path and one drive-letter path.
fn dirty_project() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let proj = home.path().join("proj");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join("src/main.rs"), format!("fn main() {{\n    let t = \"{}\";\n}}\n", fake_github_token())).unwrap();
    std::fs::write(proj.join("README.md"), format!("Built in {}\nSaves go to {}\n", fake_user_path(), fake_drive_path())).unwrap();
    let cfg = config(home.path(), &[]);
    (home, proj, cfg)
}

fn clean_project() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let proj = home.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("README.md"), "A tool.\nSettings go in %APPDATA%\\tool\\config.toml.\nMail a@example.com.\n").unwrap();
    std::fs::write(proj.join("main.rs"), "fn main() { let api_key = std::env::var(\"API_KEY\"); }\n").unwrap();
    let cfg = config(home.path(), &[]);
    (home, proj, cfg)
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn fake_key_user_path_and_drive_letter_are_flagged() {
    let (_home, proj, cfg) = dirty_project();
    let r = run(&["scan", s(&proj), "--config", s(&cfg)]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    for rule in ["secret.github-token", "path.user-home", "path.drive-letter"] {
        assert!(r.out.contains(rule), "missing {rule} in:\n{}", r.out);
    }
    assert!(r.out.contains("src/main.rs:2:14"), "{}", r.out);
    assert!(r.out.contains("README.md:1:"), "{}", r.out);
    assert!(r.out.contains("3 findings: 1 high, 1 medium, 1 low"), "{}", r.out);
}

#[test]
fn clean_project_passes() {
    let (_home, proj, cfg) = clean_project();
    let r = run(&["scan", s(&proj), "--config", s(&cfg)]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(r.out.starts_with("No findings. Scanned 2 files in the folder."), "{}", r.out);
}

#[test]
fn output_never_shows_a_whole_secret_name_or_folder() {
    let (home, proj, _) = dirty_project();
    let cfg = config(home.path(), &["Pat Tester"]);
    std::fs::write(proj.join("NOTES.md"), format!("by Pat Tester, {}\n", fake_aws_key())).unwrap();
    let text = run(&["scan", s(&proj), "--config", s(&cfg)]);
    let json = run(&["scan", s(&proj), "--config", s(&cfg), "--json"]);
    assert_eq!(run(&["accept", s(&proj), "--config", s(&cfg)]).code, 0);
    let baseline = std::fs::read_to_string(proj.join(".release-scrub-baseline.json")).unwrap();
    let home_text = home.path().to_str().unwrap();
    for (what, body) in [("text", &text.out), ("json", &json.out), ("baseline", &baseline)] {
        for secret in [fake_github_token(), fake_aws_key(), "pat-tester".into(), "Pat Tester".into(), home_text.into()] {
            assert!(!body.contains(&secret), "{what} output shows {secret}:\n{body}");
        }
    }
    assert!(text.out.contains("ghp_… (40 chars)"), "{}", text.out);
    assert!(text.out.contains("personal term 1 (P***)"), "{}", text.out);
    assert!(text.out.contains(r"C:\Users\p***"), "{}", text.out);
}

#[test]
fn both_argument_orders_give_the_same_report() {
    let (_home, proj, cfg) = dirty_project();
    let a = run(&["scan", "--json", s(&proj), "--config", s(&cfg)]);
    let b = run(&["scan", "--config", s(&cfg), s(&proj), "--json"]);
    assert_eq!(a.code, 1);
    assert_eq!((a.code, &a.out), (b.code, &b.out));
    let v: serde_json::Value = serde_json::from_str(&a.out).unwrap();
    assert_eq!(v["target"], ".");
    assert_eq!(v["exit_code"], 1);
    let rules: Vec<&str> = v["findings"].as_array().unwrap().iter().map(|f| f["rule"].as_str().unwrap()).collect();
    assert_eq!(rules.len(), 3, "{rules:?}");
}

#[test]
fn accepted_findings_pass_and_new_ones_still_fail() {
    let (_home, proj, cfg) = dirty_project();
    let acc = run(&["accept", s(&proj), "--config", s(&cfg)]);
    assert_eq!(acc.code, 0, "{}", acc.err);
    assert!(acc.out.contains("Accepted 3 findings"), "{}", acc.out);
    let again = run(&["scan", s(&proj), "--config", s(&cfg)]);
    assert_eq!(again.code, 0, "{}", again.out);
    assert!(again.out.contains("3 accepted findings in .release-scrub-baseline.json not shown"), "{}", again.out);

    std::fs::write(proj.join("deploy.txt"), format!("key {}\n", fake_aws_key())).unwrap();
    let after = run(&["scan", s(&proj), "--config", s(&cfg)]);
    assert_eq!(after.code, 1);
    assert!(after.out.contains("1 finding: 1 high"), "{}", after.out);
    assert!(!after.out.contains("github-token"), "{}", after.out);
    let all = run(&["scan", s(&proj), "--config", s(&cfg), "--show-accepted"]);
    assert!(all.out.contains("github-token"), "{}", all.out);
}

#[test]
fn personal_terms_in_the_project_config_are_refused() {
    let (_home, proj, cfg) = clean_project();
    std::fs::write(proj.join("release-scrub.toml"), "personal_terms = [\"Pat\"]\n").unwrap();
    let r = run(&["scan", s(&proj), "--config", s(&cfg)]);
    assert_eq!(r.code, 2);
    assert!(r.err.contains("ships with the project"), "{}", r.err);
}

#[test]
fn project_config_can_skip_and_allow() {
    let (_home, proj, cfg) = dirty_project();
    std::fs::write(proj.join("release-scrub.toml"), "skip = [\"src/\"]\nallowed_drives = [\"E:\"]\nallowed_user_names = [\"pat-tester\"]\n").unwrap();
    let r = run(&["scan", s(&proj), "--config", s(&cfg)]);
    assert_eq!(r.code, 0, "{}", r.out);
}

#[test]
fn problems_exit_with_their_own_codes() {
    let (home, proj, cfg) = clean_project();
    let missing = run(&["scan", s(&home.path().join("nope")), "--config", s(&cfg)]);
    assert_eq!(missing.code, 4);
    assert!(missing.err.contains("not found"), "{}", missing.err);
    assert_eq!(run(&["scan", s(&proj), "--bogus"]).code, 2);
    assert_eq!(run(&["scan", s(&proj), "--config", s(&home.path().join("no.toml"))]).code, 4);
    std::fs::write(home.path().join("bad.toml"), "personal_terms = \"one\"\n").unwrap();
    assert_eq!(run(&["scan", s(&proj), "--config", s(&home.path().join("bad.toml"))]).code, 2);
    std::fs::write(home.path().join("typo.toml"), "personal_term = []\n").unwrap();
    assert_eq!(run(&["scan", s(&proj), "--config", s(&home.path().join("typo.toml"))]).code, 2);
    assert_eq!(run(&["scan", s(&proj.join("README.md")), "--history", "--config", s(&cfg)]).code, 2);
    assert_eq!(run(&["scan", s(&proj), "--history", "--config", s(&cfg)]).code, 4, "not a git repository");
}

#[test]
fn every_mode_exits() {
    let home = tempfile::tempdir().unwrap();
    let cfg = home.path().join("cfg").join("release-scrub.toml");
    let first = run(&["init", "--config", s(&cfg)]);
    assert_eq!(first.code, 0, "{}", first.err);
    assert!(first.out.starts_with("Created "));
    let second = run(&["init", "--config", s(&cfg)]);
    assert_eq!(second.code, 0);
    assert!(second.out.starts_with("Config already exists"));
    // The starter config parses and holds no terms.
    let (_h, proj, _) = clean_project();
    let r = run(&["scan", s(&proj), "--config", s(&cfg)]);
    assert!(r.code == 0 || r.code == 1, "{}", r.err);
    let rules = run(&["rules"]);
    assert_eq!(rules.code, 0);
    assert!(rules.out.contains("path.user-home"));
    assert_eq!(run(&["--help"]).code, 0);
    assert_eq!(run(&["--version"]).code, 0);
    assert_eq!(run(&[]).code, 2);
}

#[test]
fn sensitive_files_emails_and_binaries() {
    let (_home, proj, cfg) = clean_project();
    std::fs::write(proj.join(".env"), "A=1\n").unwrap();
    std::fs::write(proj.join(".env.example"), "A=\n").unwrap();
    std::fs::write(proj.join("AUTHORS"), "pat.someone@mail.test.org\n").unwrap();
    let mut exe = vec![0u8, 1, 2, 3];
    exe.extend_from_slice(fake_user_path().as_bytes());
    exe.extend_from_slice(&[0, 0, 9]);
    std::fs::write(proj.join("tool.exe"), &exe).unwrap();
    let r = run(&["scan", s(&proj), "--config", s(&cfg)]);
    assert_eq!(r.code, 1);
    assert!(r.out.contains(".env  ") && r.out.contains("file named .env\n"), "{}", r.out);
    assert!(!r.out.contains(".env.example"), "{}", r.out);
    assert!(r.out.contains("p***@mail.test.org"), "{}", r.out);
    assert!(r.out.contains("tool.exe (byte 4)"), "{}", r.out);
    // One file named on the command line.
    let one = run(&["scan", s(&proj.join("tool.exe")), "--config", s(&cfg)]);
    assert_eq!(one.code, 1);
    assert!(one.out.contains("Scanned 1 file (tool.exe)"), "{}", one.out);
}

fn git(dir: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=Fixture", "-c", "user.email=fixture@example.com", "-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn history_finds_what_the_files_no_longer_show() {
    let (_home, proj, cfg) = clean_project();
    if !git(&proj, &["init", "-q"]) {
        eprintln!("git is not installed: skipped");
        return;
    }
    std::fs::write(proj.join("deploy.txt"), format!("key {}\n", fake_aws_key())).unwrap();
    std::fs::write(proj.join("ignored.log"), format!("key {}\n", fake_github_token())).unwrap();
    std::fs::write(proj.join(".gitignore"), "*.log\n").unwrap();
    assert!(git(&proj, &["add", "."]));
    assert!(git(&proj, &["commit", "-q", "-m", "first"]));
    std::fs::remove_file(proj.join("deploy.txt")).unwrap();
    assert!(git(&proj, &["add", "-A"]));
    assert!(git(&proj, &["commit", "-q", "-m", "second"]));

    let tree = run(&["scan", s(&proj), "--config", s(&cfg)]);
    assert_eq!(tree.code, 0, "ignored files are not part of a release: {}", tree.out);
    assert!(tree.out.contains("git would include"), "{}", tree.out);
    let hist = run(&["scan", "--history", s(&proj), "--config", s(&cfg)]);
    assert_eq!(hist.code, 1, "{}{}", hist.out, hist.err);
    assert!(hist.out.contains("deploy.txt:1:5") && hist.out.contains("secret.aws-access-key"), "{}", hist.out);
    assert!(hist.out.contains("and 2 commits"), "{}", hist.out);
    // The author and committer lines of one commit are one commit, not two.
    let terms = config(proj.parent().unwrap(), &["Fixture"]);
    let named = run(&["scan", "--history", s(&proj), "--config", s(&terms)]);
    assert!(named.out.contains("personal term 1 (F***)  (2 commits)"), "{}", named.out);
    let all = run(&["scan", s(&proj), "--all-files", "--config", s(&cfg)]);
    assert_eq!(all.code, 1, "--all-files reads ignored files too: {}", all.out);
}

#[test]
fn a_key_header_counts_only_with_a_key_body() {
    let (_home, proj, cfg) = clean_project();
    let header = format!("-----BEGIN {} KEY-----", "PRIVATE");
    std::fs::write(proj.join("pem.rs"), format!("const TAG: &str = \"{header}\";\nfn parse() {{}}\n")).unwrap();
    assert_eq!(run(&["scan", s(&proj), "--config", s(&cfg)]).code, 0, "a PEM parser is not a key");
    std::fs::write(proj.join("server.txt"), format!("{header}\n{}\n", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ".repeat(2))).unwrap();
    let r = run(&["scan", s(&proj), "--config", s(&cfg)]);
    assert_eq!(r.code, 1);
    assert!(r.out.contains("server.txt:1:1") && r.out.contains("secret.private-key"), "{}", r.out);
}
