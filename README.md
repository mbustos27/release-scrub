# release-scrub

A command-line check to run before a release. It looks through a project for secrets and personal data: API keys and tokens, private keys, `.env` files, user folders such as `C:\Users\<name>`, hard-coded drive letters, email addresses, and personal terms you list. It exits with code 1 when it finds any, so a release script or CI job can stop on it.

It never prints a whole secret, user name, email or personal term: each finding shows only enough to recognise it (`ghp_… (40 chars)`, `C:\Users\p***`, `p***@mail.example.org`). Paths in the report are relative to the project, so the report itself is safe to paste.

```
release-scrub scan                     # the project in this folder
release-scrub scan path\to\project --history      # also every commit in the git history
release-scrub scan target\release\tool.exe        # one file, such as a built program
release-scrub scan --json              # a JSON report on stdout
release-scrub accept                   # record the current findings as meant to ship
release-scrub init                     # create the user config for personal terms
release-scrub rules                    # what each rule looks for
```

Exit codes: `0` no findings, `1` findings, `2` usage or config error, `4` could not scan (the folder or a file could not be read, or `--history` outside a git repository: nothing was judged, and it is never reported as a pass).

## What is scanned

- **In a git repository**, the files git would include: tracked files and new files that `.gitignore` does not exclude. Ignored files cannot ship, so they are left out. `--all-files` scans every file in the folder instead.
- **Elsewhere**, every file in the folder, except inside `.git`, `target`, `node_modules`, `.venv` and `__pycache__`.
- **Binary files** (programs, libraries) are scanned for readable strings, ASCII and UTF-16, for tokens, user folders and personal terms. A compiled program often carries the path it was built in, user name included. Each value is reported once, with a count.
- **`--history`** reads `git log --all -p` and scans every line any commit added, plus each commit's author, committer and message. A finding the current files still show is reported once, as a file finding. History findings name the newest commit that has them. Nothing in the repository is changed.
- Files over 64 MB are listed as not scanned.

## Rules

| Rule | Severity | Finds |
| --- | --- | --- |
| `secret.*` | high | AWS, GitHub, Anthropic, OpenAI, Slack, Stripe, Google, npm and Tavily keys; JSON web tokens; PEM private keys (a header followed by a key body); `user:password@` in URLs; a quoted value given to a name like `api_key`, `token` or `password` (placeholders such as `your-key-here` or `${TOKEN}` are passed over) |
| `file.sensitive-name` | high | `.env` (not `.env.example`), `*.pem`, `*.key`, `*.pfx`, `*.p12`, `id_rsa`, `.netrc`, `credentials.json`, ... |
| `path.user-home` | medium | `C:\Users\<name>`, `/home/<name>`, `/Users/<name>`. Placeholders such as `<name>`, `%USERNAME%` and `$USER`, and folders like `Public`, are passed over. |
| `personal.term` | medium | Your personal terms, this computer's user name, and the project's git `user.name` and `user.email` |
| `pii.email` | medium | Email addresses not on the allow list |
| `path.drive-letter` | low | A drive letter in a path, such as `D:\` |

Where two findings overlap, the more specific one is reported.

## Settings

**The user config** holds what must not ship and stays on your computer. `release-scrub init` creates it with comments:

- Windows: `%APPDATA%\release-scrub\release-scrub.toml`
- Elsewhere: `$XDG_CONFIG_HOME/release-scrub/release-scrub.toml`, or `~/.config/release-scrub/release-scrub.toml`
- Or any file, named by `--config FILE` or the `RELEASE_SCRUB_CONFIG` environment variable

```toml
personal_terms = ["Pat Example", "patx"]   # matched as whole words, any case
include_os_username = true                 # this computer's user name counts as a personal term
include_git_identity = true                # so do git user.name and user.email
allowed_emails = ["*@my-project.org"]      # * matches any run of characters
allowed_user_names = []                    # user folder names that may ship
allowed_drives = []                        # drive letters that may ship, such as "C"
skip = ["docs/old/", "*.lock"]             # written like .gitignore lines
```

**A project config**, `release-scrub.toml` at the project's top, takes the same settings except `personal_terms`: the project file ships with the project, so a project file that lists personal terms is refused (exit 2). Lists from both files are combined.

Always allowed: `*@example.com`, `*@example.org`, `*@example.net`, `noreply@*`, `no-reply@*`, `*@users.noreply.github.com`, `git@github.com`, and user folders named `Public`, `Default` or a placeholder name such as `user` or `yourname`.

## Accepting findings

Some findings are meant to ship: a support address, a drive letter in an example. `release-scrub accept` scans (add `--history` to include history findings) and adds every finding to `.release-scrub-baseline.json` in the project. Later scans pass over them and say how many were passed over; `--show-accepted` lists them again.

The baseline holds the rule, the relative path and a SHA-256 fingerprint of rule, path and value. It never holds the value. A fingerprint of a short, guessable value such as a name can be confirmed by someone who guesses the name, so fix personal data rather than accept it. A fingerprint has no line number: moving a line keeps it accepted, and a changed value is a new finding.

## In a release

`gate.ps1` runs format, clippy, the tests and a scan of this project with itself. The release workflow (`.github/workflows/release.yml`) builds the Windows zip from a version tag and scans the built program before packaging it.

## Building

Rust 1.88 or newer. `cargo build --release`; the program is `target/release/release-scrub` (`.exe` on Windows).
