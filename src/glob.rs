//! Small glob matchers: one for project paths (like .gitignore lines), one for plain text such as email addresses.

use regex::Regex;

/// A path pattern, matched against paths relative to the project with `/` separators, ignoring case.
/// `*` stays inside one folder, `**` crosses folders, `?` is one character. A pattern without `/` matches
/// at any depth. A pattern also matches everything inside a folder it matches.
pub fn path_glob(pattern: &str) -> Regex {
    let p = pattern.trim().replace('\\', "/");
    let p = p.strip_prefix("./").unwrap_or(&p);
    let anchored = p.starts_with('/');
    let p = p.trim_matches('/');
    let mut re = String::from("(?i)^");
    if !anchored && !p.contains('/') {
        re.push_str("(?:.*/)?");
    }
    let chars: Vec<char> = p.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                if chars.get(i + 2) == Some(&'/') {
                    re.push_str("(?:.*/)?");
                    i += 3;
                } else {
                    re.push_str(".*");
                    i += 2;
                }
                continue;
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    re.push_str("(?:/.*)?$");
    Regex::new(&re).expect("every character outside * and ? is escaped")
}

/// A text pattern where `*` is any run of characters and `?` one character, ignoring case.
pub fn text_glob(pattern: &str) -> Regex {
    let mut re = String::from("(?i)^");
    for c in pattern.trim().chars() {
        match c {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push('$');
    Regex::new(&re).expect("every character outside * and ? is escaped")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_patterns() {
        assert!(path_glob("*.lock").is_match("Cargo.lock"));
        assert!(path_glob("*.lock").is_match("sub/Cargo.lock"));
        assert!(path_glob("docs/").is_match("docs/a/b.md"));
        assert!(!path_glob("docs/").is_match("other/docs.md"));
        assert!(path_glob("fixtures").is_match("tests/fixtures/x.txt"));
        assert!(path_glob("src/*.rs").is_match("src/main.rs"));
        assert!(!path_glob("src/*.rs").is_match("src/a/main.rs"));
        assert!(path_glob("src/**/*.rs").is_match("src/a/main.rs"));
        assert!(path_glob("src/**/*.rs").is_match("src/main.rs"));
        assert!(path_glob("/README.md").is_match("README.md"));
        assert!(!path_glob("/README.md").is_match("docs/README.md"));
    }

    #[test]
    fn text_patterns() {
        assert!(text_glob("*@example.com").is_match("A.B@Example.com"));
        assert!(text_glob("noreply@*").is_match("noreply@github.com"));
        assert!(!text_glob("*@example.com").is_match("a@example.com.evil"));
    }
}
