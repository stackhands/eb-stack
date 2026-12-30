//! The bounded deterministic fuzz harness in the normal test suite.

use eb_stack::fuzz_harness::{
    fuzz_limit, inputs, replay, stays_inside, Scratch, DEFAULT_LIMIT, MAX_LIMIT, SOURCE_SEEDED,
    TARGETS,
};
use std::path::PathBuf;

fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fuzz_corpus")
}

#[test]
fn every_target_replays_its_corpus_and_mutations() {
    let limit = fuzz_limit();
    assert!((1..=MAX_LIMIT).contains(&limit));
    for target in TARGETS {
        let ran = replay(target, limit);
        assert_eq!(ran, target.corpus.len() + 1 + limit, "{}", target.name);
    }
}

#[test]
fn replay_is_deterministic_and_starts_with_the_corpus() {
    for target in TARGETS {
        let first = inputs(target, 16);
        let second = inputs(target, 16);
        assert_eq!(first, second, "{}", target.name);
        for (index, entry) in target.corpus.iter().enumerate() {
            assert_eq!(first[index], entry.to_vec(), "{}", target.name);
        }
        assert!(first[target.corpus.len()].is_empty(), "{}", target.name);
    }
}

#[test]
fn the_committed_corpus_is_the_embedded_corpus() {
    let mut dirs: Vec<String> = std::fs::read_dir(corpus_dir())
        .expect("tests/fuzz_corpus")
        .map(|entry| {
            entry
                .expect("corpus entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    dirs.sort();
    let mut names: Vec<String> = TARGETS
        .iter()
        .filter(|target| !SOURCE_SEEDED.contains(&target.name))
        .map(|target| target.name.to_string())
        .collect();
    names.sort();
    assert_eq!(dirs, names);
    for target in TARGETS {
        if SOURCE_SEEDED.contains(&target.name) {
            assert!(!target.corpus.is_empty(), "{}", target.name);
            continue;
        }
        let mut files: Vec<PathBuf> = std::fs::read_dir(corpus_dir().join(target.name))
            .expect("target corpus")
            .map(|entry| entry.expect("corpus file").path())
            .collect();
        files.sort();
        let on_disk: Vec<Vec<u8>> = files
            .iter()
            .map(|file| std::fs::read(file).expect("corpus bytes"))
            .collect();
        let embedded: Vec<Vec<u8>> = target.corpus.iter().map(|entry| entry.to_vec()).collect();
        assert_eq!(on_disk, embedded, "{}", target.name);
    }
}

#[test]
fn every_target_has_a_cargo_fuzz_binary() {
    let fuzz = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz");
    let manifest = std::fs::read_to_string(fuzz.join("Cargo.toml")).expect("fuzz/Cargo.toml");
    for target in TARGETS {
        assert!(
            manifest.contains(&format!("name = \"{}\"", target.name)),
            "{}",
            target.name
        );
        let body = std::fs::read_to_string(
            fuzz.join("fuzz_targets")
                .join(format!("{}.rs", target.name)),
        )
        .expect("cargo-fuzz target");
        assert!(
            body.contains(&format!("eb_stack::fuzz_harness::{}(data)", target.name)),
            "{}",
            target.name
        );
    }
}

#[test]
fn the_default_limit_is_inside_the_bound() {
    assert!((1..=MAX_LIMIT).contains(&DEFAULT_LIMIT));
}

#[test]
fn the_scratch_gate_keeps_every_open_inside() {
    let scratch = Scratch::new().expect("scratch");
    let root = scratch.root();
    assert!(stays_inside(root, b"input.eb"));
    assert!(stays_inside(root, b"d/b"));
    assert!(stays_inside(root, b"d/../input.eb"));
    assert!(!stays_inside(root, b"input.eb\0"));
    assert!(!stays_inside(root, b"/etc/passwd"));
    assert!(!stays_inside(root, b"../outside"));
    assert!(!stays_inside(root, b"d/../../outside"));
    #[cfg(unix)]
    {
        assert!(stays_inside(root, b"inner"));
        assert!(!stays_inside(root, b"link"));
        assert!(!stays_inside(root, b"link/outside"));
        assert!(!stays_inside(root, b"out/etc/passwd"));
    }
    assert!(scratch.read(b"../outside").is_err());
    assert!(scratch.write("../outside", b"x").is_err());
    assert_eq!(scratch.read(b"d/b").expect("d/b"), b"bravo");
}
