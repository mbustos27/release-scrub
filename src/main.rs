//! release-scrub: finds secrets and personal data in a project before it is released.
//!
//! Exit codes: 0 no findings, 1 findings, 2 usage or config error, 4 could not scan (nothing was judged).

mod baseline;
mod config;
mod glob;
mod history;
mod report;
mod rules;
mod scan;

use clap::{Args, Parser, Subcommand};
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;

/// A run that ends early: the code it exits with and the line it prints on stderr.
pub struct Fail {
    pub code: u8,
    pub message: String,
}

impl Fail {
    pub fn usage(message: impl Into<String>) -> Fail {
        Fail { code: 2, message: message.into() }
    }
    pub fn cannot(message: impl Into<String>) -> Fail {
        Fail { code: 4, message: message.into() }
    }
}

#[derive(Parser)]
#[command(
    name = "release-scrub",
    version,
    about = "Finds secrets and personal data in a project before it is released.",
    after_help = "Exit codes: 0 no findings, 1 findings, 2 usage or config error, 4 could not scan (nothing was judged)."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a project folder or one file. Exits 1 when anything is found.
    Scan(ScanArgs),
    /// Scan, then record every finding as accepted in the project's .release-scrub-baseline.json.
    Accept(ScanArgs),
    /// Create the user config file. Personal terms live there, never in a project.
    Init(InitArgs),
    /// List the rules and what each one looks for.
    Rules,
}

#[derive(Args)]
struct ScanArgs {
    /// Project folder, or one file such as a built program.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Also scan every commit in the git history (read-only).
    #[arg(long)]
    history: bool,
    /// Print a JSON report on stdout instead of text.
    #[arg(long)]
    json: bool,
    /// User config file. Default: RELEASE_SCRUB_CONFIG, else release-scrub.toml in the per-user config folder.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// In a git repository, scan every file in the folder instead of only the files git would include.
    #[arg(long)]
    all_files: bool,
    /// Also list findings already accepted in the baseline.
    #[arg(long)]
    show_accepted: bool,
}

#[derive(Args)]
struct InitArgs {
    /// Where to create the config. Default: RELEASE_SCRUB_CONFIG, else the per-user config folder.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan(a) => run_scan(&a, false),
        Command::Accept(a) => run_scan(&a, true),
        Command::Init(a) => run_init(&a),
        Command::Rules => {
            print!("{}", report::rules_table());
            Ok(0)
        }
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(f) => {
            eprintln!("release-scrub: {}", f.message);
            ExitCode::from(f.code)
        }
    }
}

fn run_scan(a: &ScanArgs, accept: bool) -> Result<u8, Fail> {
    let target = scan::Target::resolve(&a.path)?;
    if a.history && target.file.is_some() {
        return Err(Fail::usage("--history scans a folder's git history, not one file"));
    }
    let cfg = config::load(a.config.as_deref(), &target.root)?;
    let matcher = rules::Matcher::new(&cfg);
    let mut outcome = scan::scan_target(&target, &cfg, &matcher, a.all_files);
    if a.history {
        let (found, commits) = history::scan(&target, &a.path, &cfg, &matcher)?;
        // A value still in the files is reported there; history adds only what the files no longer show.
        let present: HashSet<String> = outcome.findings.iter().map(|f| f.fingerprint.clone()).collect();
        outcome.findings.extend(found.into_iter().filter(|f| !present.contains(&f.fingerprint)));
        outcome.commits = Some(commits);
    }

    let base_path = target.root.join(baseline::FILE_NAME);
    let mut base = baseline::load(&base_path)?;
    if accept {
        let added = base.add(&outcome.findings);
        baseline::save(&base_path, &base)?;
        report::accepted(a.json, added, base.accepted.len());
        return Ok(0);
    }

    let (old, new): (Vec<&scan::Finding>, Vec<&scan::Finding>) = outcome.findings.iter().partition(|f| base.contains(&f.fingerprint));
    let code = if !new.is_empty() {
        1
    } else if outcome.unreadable() > 0 {
        4
    } else {
        0
    };
    let shown: Vec<&scan::Finding> = if a.show_accepted { outcome.findings.iter().collect() } else { new.clone() };
    let view = report::View { target: &target, outcome: &outcome, shown: &shown, new: &new, accepted: old.len(), terms: cfg.terms.len(), code };
    if a.json {
        println!("{}", report::json(&view));
    } else {
        print!("{}", report::text(&view));
    }
    Ok(code)
}

fn run_init(a: &InitArgs) -> Result<u8, Fail> {
    let (path, _) = config::user_config_path(a.config.as_deref())
        .ok_or_else(|| Fail::cannot("no per-user config folder is known on this system: pass --config FILE or set RELEASE_SCRUB_CONFIG"))?;
    if path.exists() {
        println!("Config already exists: {}", path.display());
        return Ok(0);
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| Fail::cannot(format!("cannot create {}: {}", dir.display(), scan::io_reason(&e))))?;
    }
    std::fs::write(&path, config::TEMPLATE).map_err(|e| Fail::cannot(format!("cannot write {}: {}", path.display(), scan::io_reason(&e))))?;
    println!("Created {}. Personal terms go in its personal_terms list.", path.display());
    Ok(0)
}
