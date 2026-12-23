//! Words a generated build list may hold.
//!
//! A build-list line is run as `eb <words>`. Readers split a line on
//! whitespace, some of them honouring shell quotes, and take a leading `#`
//! as a comment. A name this crate discovers (an easyconfig file name from a
//! recipe tree, a git tree or a registry, or a path built from one) is
//! written as one word, so it must stay one word under every such reader and
//! must not read as an option. Lines a person wrote in an input list are not
//! checked here.

use crate::cli_parse::UsageError;

/// Why `word` cannot be one word of a build-list line, or `None`.
///
/// Refused: the empty word, any control character (newline, tab and NUL
/// among them), any whitespace, and the quote characters `'`, `"` and `\`.
pub fn refusal(word: &str) -> Option<String> {
    if word.is_empty() {
        return Some("it is empty".into());
    }
    for c in word.chars() {
        if c.is_control() {
            return Some(format!(
                "it holds the control character {c:?}, which ends a word or a line"
            ));
        }
        if c.is_whitespace() {
            return Some("it holds whitespace, which splits it into more `eb` words".into());
        }
        if matches!(c, '\'' | '"' | '\\') {
            return Some(format!(
                "it holds {c}, which a build-list reader takes as quoting"
            ));
        }
    }
    None
}

/// Why `word` cannot start a build-list line, or `None`: every reason of
/// [`refusal`], and a leading `-` (an `eb` option) or `#` (a comment).
pub fn first_word_refusal(word: &str) -> Option<String> {
    if let Some(why) = refusal(word) {
        return Some(why);
    }
    if word.starts_with('-') {
        return Some("it starts with `-`, which `eb` reads as an option".into());
    }
    if word.starts_with('#') {
        return Some("it starts with `#`, which makes the line a comment".into());
    }
    None
}

fn rejected(word: &str, found: &str, why: String) -> UsageError {
    UsageError::new(format!(
        "{found:?}: {word:?} cannot be written into a build list: {why}"
    ))
}

/// `word` when it can follow the first word of a build-list line. `found`
/// names where the word comes from, a file or an option, for the error.
pub fn word<'a>(word: &'a str, found: &str) -> Result<&'a str, UsageError> {
    match refusal(word) {
        Some(why) => Err(rejected(word, found, why)),
        None => Ok(word),
    }
}

/// `word` when it can start a build-list line, the place of the easyconfig.
/// `found` names the file the word comes from, for the error.
pub fn first_word<'a>(word: &'a str, found: &str) -> Result<&'a str, UsageError> {
    match first_word_refusal(word) {
        Some(why) => Err(rejected(word, found, why)),
        None => Ok(word),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// File names that would add `eb` words or lines when written unchecked.
    const HOSTILE: &[&str] = &[
        "a b.eb",
        "x.eb\n--hooks=h.py",
        "-x.eb",
        "a\tb.eb",
        "it's.eb",
        "a\"b.eb",
        "a\\ b.eb",
        "a\rb.eb",
        "a\0b.eb",
        "a\u{a0}b.eb",
        "#x.eb",
        "",
    ];

    #[test]
    fn hostile_names_cannot_start_a_line() {
        for name in HOSTILE {
            let error = first_word(name, "/home/alice/recipes").unwrap_err();
            let text = error.to_string();
            assert!(text.contains(&format!("{name:?}")), "{text}");
            assert!(text.contains("/home/alice/recipes"), "{text}");
            assert!(
                text.contains("cannot be written into a build list"),
                "{text}"
            );
        }
    }

    #[test]
    fn easyconfig_names_and_paths_are_kept() {
        for name in [
            "GROMACS-2026.3-foss-2026.1-CUDA-13.0.2.eb",
            "o/OpenMPI/OpenMPI-5.0.10-GCC-15.2.0.eb",
            "/home/alice/easyconfigs/z/zlib/zlib-1.3.1-GCCcore-15.2.0.eb",
            "libstdc++-14.3.0.eb",
            "Qt6-6.9.3_fix~1.eb",
        ] {
            assert_eq!(first_word(name, name).unwrap(), name);
            assert_eq!(word(name, name).unwrap(), name);
        }
    }

    #[test]
    fn a_later_word_may_be_an_option_but_stays_one_word() {
        assert_eq!(
            word("--include-systems=gpu-a,gpu-b", "--gpu-system").unwrap(),
            "--include-systems=gpu-a,gpu-b"
        );
        assert!(first_word_refusal("--include-systems=gpu-a").is_some());
        for hostile in [
            "--include-systems=a b",
            "--include-systems=a\n--hooks=h.py",
            "--robot-paths='/x",
            "",
        ] {
            assert!(word(hostile, "--gpu-system").is_err(), "{hostile:?}");
        }
    }

    #[test]
    fn the_reason_names_what_the_name_would_do() {
        assert!(first_word_refusal("a b.eb").unwrap().contains("whitespace"));
        assert!(first_word_refusal("x.eb\n--hooks=h.py")
            .unwrap()
            .contains("control character"));
        assert!(first_word_refusal("-x.eb").unwrap().contains("option"));
        assert!(first_word_refusal("it's.eb").unwrap().contains("quoting"));
        assert!(first_word_refusal("#x.eb").unwrap().contains("comment"));
        assert!(first_word_refusal("").unwrap().contains("empty"));
    }
}
