//! Bounded fuzz harness for the parsers, decoders and encoders of eb-stack.
//!
//! Each target takes raw bytes, cuts them to `MAX_INPUT`, and feeds them to
//! one family of parsers. The cargo-fuzz binaries in `fuzz/` call these
//! targets, and `replay` runs the same targets in the normal test suite.
//! Every file the harness opens is inside one `Scratch` tree.

use crate::domain::{Candidate, Criterion, StackLock, Toolchain};
use crate::eb_emit::EmitParams;
use crate::package::PackagePlan;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

/// The longest input a target reads, in bytes.
pub const MAX_INPUT: usize = 64 * 1024;

/// The number of mutated inputs `replay` runs when `EB_STACK_FUZZ_LIMIT` is unset.
pub const DEFAULT_LIMIT: usize = 256;

/// The largest value `EB_STACK_FUZZ_LIMIT` accepts.
pub const MAX_LIMIT: usize = 1_000_000;

/// The seed of the mutation generator `replay` uses.
pub const SEED: u64 = 0x9e37_79b9_7f4a_7c15;

/// One fuzz target: its cargo-fuzz binary name, its corpus, and its body.
pub struct Target {
    /// The cargo-fuzz binary name and, unless `SOURCE_SEEDED` lists it, the
    /// corpus directory under `tests/fuzz_corpus`.
    pub name: &'static str,
    /// The corpus entries, in name order for a corpus directory.
    pub corpus: &'static [&'static [u8]],
    /// The body that feeds one input to the parsers.
    pub run: fn(&[u8]),
}

macro_rules! corpus {
    ($dir:literal, [$($file:literal),* $(,)?]) => {
        &[$(include_bytes!(concat!("../tests/fuzz_corpus/", $dir, "/", $file)) as &[u8]),*]
    };
}

/// Every fuzz target, in the order `replay` runs them.
pub const TARGETS: &[Target] = &[
    Target {
        name: "easyconfig",
        corpus: corpus!("easyconfig", ["locals.eb", "system.eb", "templates.eb"]),
        run: easyconfig,
    },
    Target {
        name: "easystack",
        corpus: corpus!("easystack", ["entries.yml", "label.txt"]),
        run: easystack,
    },
    Target {
        name: "cli",
        corpus: corpus!("cli", ["format.txt", "foss.txt", "system.txt"]),
        run: cli,
    },
    Target {
        name: "domain",
        corpus: corpus!("domain", ["criterion.txt", "lock.json"]),
        run: domain,
    },
    Target {
        name: "version",
        corpus: corpus!(
            "version",
            [
                "ceiling.txt",
                "date.txt",
                "open-date.txt",
                "open-series.txt",
                "pre.txt",
                "range.txt",
                "wide.txt"
            ]
        ),
        run: version,
    },
    Target {
        name: "modulerc",
        corpus: corpus!("modulerc", ["alias.lua"]),
        run: modulerc,
    },
    Target {
        name: "patch",
        corpus: corpus!(
            "patch",
            [
                "climb.diff",
                "dot.diff",
                "opts.txt",
                "recipe.eb",
                "unified.diff",
            ]
        ),
        run: patch,
    },
    Target {
        name: "osv",
        corpus: corpus!("osv", ["advisory.json", "percent.txt", "purl.txt"]),
        run: osv,
    },
    Target {
        name: "sbom",
        corpus: corpus!("sbom", ["bom.json", "lock.json", "qualifier.txt"]),
        run: sbom,
    },
    Target {
        name: "manifest",
        corpus: corpus!("manifest", ["plan.json", "warehouse.json"]),
        run: manifest,
    },
    Target {
        name: "spack",
        corpus: corpus!("spack", ["equals.py", "package.py", "star.py"]),
        run: spack,
    },
    Target {
        name: "wheel",
        corpus: corpus!("wheel", ["checksums.eb", "python.txt"]),
        run: wheel,
    },
    Target {
        name: "pypi",
        corpus: corpus!(
            "pypi",
            [
                "extras.txt",
                "pin-after-extra.txt",
                "requirements.txt",
                "warehouse.json"
            ]
        ),
        run: pypi,
    },
    Target {
        name: "cran",
        corpus: corpus!("cran", ["DESCRIPTION", "cran.json"]),
        run: cran,
    },
    Target {
        name: "cargo",
        corpus: corpus!("cargo", ["Cargo.toml.seed", "crates.json"]),
        run: cargo,
    },
    Target {
        name: "emit",
        corpus: corpus!("emit", ["builddeps.eb", "templates.eb"]),
        run: emit,
    },
    Target {
        name: "scratch",
        corpus: corpus!(
            "scratch",
            [
                "absolute.txt",
                "child.txt",
                "climb.txt",
                "inner.txt",
                "input.txt",
                "link.txt",
                "out.txt"
            ]
        ),
        run: scratch,
    },
    Target {
        name: "progress",
        corpus: PROGRESS_SEEDS,
        run: progress,
    },
];

/// Targets whose seeds are literals in this file rather than files under
/// `tests/fuzz_corpus`.
pub const SOURCE_SEEDED: &[&str] = &["progress"];

/// A private directory tree that holds every file the harness opens.
///
/// The tree holds `input.eb`, `d/b`, `osv/queries.json`, the symbolic link
/// `inner` to `d/b`, the symbolic link `link` to `..`, and the symbolic link
/// `out` to `/`.
pub struct Scratch {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl Scratch {
    /// Create a scratch tree under the system temporary directory.
    pub fn new() -> io::Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("eb-stack-fuzz-")
            .tempdir()?;
        let root = dir.path().canonicalize()?;
        fs::create_dir(root.join("d"))?;
        fs::create_dir(root.join("osv"))?;
        fs::write(root.join("input.eb"), b"")?;
        fs::write(root.join("d").join("b"), b"bravo")?;
        fs::write(root.join("osv").join("queries.json"), b"{\"queries\": []}")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("d/b", root.join("inner"))?;
            symlink("..", root.join("link"))?;
            symlink("/", root.join("out"))?;
        }
        Ok(Self { _dir: dir, root })
    }

    /// The canonical scratch root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `root/rel` when `stays_inside` accepts `rel`.
    pub fn resolve(&self, rel: &[u8]) -> Option<PathBuf> {
        if !stays_inside(&self.root, rel) {
            return None;
        }
        let text = std::str::from_utf8(rel).ok()?;
        Some(self.root.join(text))
    }

    /// Replace the file `rel` with `bytes` when `rel` stays inside the tree.
    ///
    /// The final component is opened without following a symbolic link.
    pub fn write(&self, rel: &str, bytes: &[u8]) -> io::Result<PathBuf> {
        let path = self
            .resolve(rel.as_bytes())
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "outside scratch"))?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(&path)?;
        file.write_all(bytes)?;
        Ok(path)
    }

    /// Read the file `rel` when `rel` stays inside the tree.
    pub fn read(&self, rel: &[u8]) -> io::Result<Vec<u8>> {
        let path = self
            .resolve(rel)
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "outside scratch"))?;
        fs::read(path)
    }
}

/// Whether `rel`, opened against the canonical `root`, stays inside `root`.
///
/// A NUL byte, an absolute path, a `..` that leaves `root`, and a symbolic
/// link on the way that resolves outside `root` are refused. A symbolic link
/// that resolves inside `root` is followed. A dangling symbolic link is refused.
pub fn stays_inside(root: &Path, rel: &[u8]) -> bool {
    if rel.contains(&0) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(rel) else {
        return false;
    };
    if text.starts_with('/') || text.starts_with('\\') {
        return false;
    }
    let relative = Path::new(text);
    if relative.is_absolute() {
        return false;
    }
    let mut current = root.to_path_buf();
    let mut depth = 0usize;
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return false;
                }
                current.pop();
                depth -= 1;
            }
            Component::Normal(name) => {
                current.push(name);
                match current.symlink_metadata() {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let Ok(target) = current.canonicalize() else {
                            return false;
                        };
                        let Ok(inside) = target.strip_prefix(root) else {
                            return false;
                        };
                        depth = inside.components().count();
                        current = target;
                    }
                    _ => depth += 1,
                }
            }
            Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    current.starts_with(root)
}

thread_local! {
    static SCRATCH: RefCell<Option<Scratch>> = const { RefCell::new(None) };
}

fn with_scratch<T>(body: impl FnOnce(&Scratch) -> T) -> Option<T> {
    SCRATCH.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = Scratch::new().ok();
        }
        slot.as_ref().map(body)
    })
}

// Malformed fuzz inputs may be rejected. Once the library emits a value,
// failure to read its own output is a finding and must stop this case.
#[track_caller]
fn round_trip<T, E: std::fmt::Debug>(result: std::result::Result<T, E>, rule: &str) -> T {
    match result {
        Ok(value) => value,
        Err(error) => panic!("{rule}: {error:?}"),
    }
}

fn bounded(data: &[u8]) -> &[u8] {
    &data[..data.len().min(MAX_INPUT)]
}

fn text_of(data: &[u8]) -> String {
    String::from_utf8_lossy(bounded(data)).into_owned()
}

fn hex_byte(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

/// A package URL whose path or version contains a bad percent escape is refused.
fn percent_escape_is_hex(text: &str) {
    let raw = text.trim();
    let Some(rest) = raw.strip_prefix("pkg:") else {
        return;
    };
    let path = rest.split(['#', '?']).next().unwrap_or(rest);
    let bad = path.split('%').skip(1).any(|tail| {
        let bytes = tail.as_bytes();
        bytes.len() < 2 || !hex_byte(bytes[0]) || !hex_byte(bytes[1])
    });
    if bad {
        assert!(
            crate::osv::parse_purl(raw).is_err(),
            "percent escape in {raw}"
        );
    }
}

/// A requirement `name[extras]pin` keeps `pin` when it has no marker.
///
/// The name stops at a parenthesis, the same cut `split_name_and_pin` uses,
/// so a parenthesis inside the name is not treated as part of the pin.
fn pin_after_extras_kept(text: &str) {
    let spec = text.trim();
    if spec.contains(';') {
        return;
    }
    let Some(open) = spec.find('[') else {
        return;
    };
    let name = spec[..open].trim();
    if name.is_empty() || name.contains(['<', '>', '=', '!', '~', '(', ')', ' ', '\t']) {
        return;
    }
    let Some(close) = spec[open..].find(']') else {
        return;
    };
    let tail = spec[open + close + 1..].trim();
    let expected = tail
        .trim_matches(|character| character == '(' || character == ')')
        .trim();
    if expected.is_empty()
        || !matches!(
            expected.as_bytes().first(),
            Some(b'<' | b'>' | b'=' | b'!' | b'~')
        )
    {
        return;
    }
    match crate::pypi::parse_pep508(spec) {
        crate::pypi::Pep508::Requirement { pin, .. } => {
            assert_eq!(pin.as_deref(), Some(expected), "{spec}");
        }
        crate::pypi::Pep508::SkipExtra { .. } | crate::pypi::Pep508::Invalid { .. } => {
            panic!("the extras list dropped the pin on {spec}");
        }
    }
}

/// `level` from `guess_patch_level` names a file that stays inside `root`.
fn patch_level_names_inside_file(files: &[(String, bool)], root: &Path, level: u32) -> bool {
    let Ok(base) = root.canonicalize() else {
        return false;
    };
    files.iter().any(|(file, _)| {
        if file.starts_with('/') || file.contains(['\\', '\0']) {
            return false;
        }
        let parts: Vec<&str> = file.split('/').filter(|part| !part.is_empty()).collect();
        if parts.contains(&"..") {
            return false;
        }
        let Some(rest) = parts.get(level as usize..) else {
            return false;
        };
        if rest.is_empty() {
            return false;
        }
        base.join(rest.join("/"))
            .canonicalize()
            .is_ok_and(|real| real.starts_with(&base) && real.is_file())
    })
}

/// Lower `text` as `format` and check the plan.
///
/// A remote patch name is one path segment.
/// A Spack `==` pin stays exact.
/// A digit-free Spack star is any version, and the plan stores no constraint.
fn lower_foreign(format: crate::foreign::ForeignFormat, text: &str) {
    let Ok(recipe) = crate::foreign::parse_foreign_str(format, text) else {
        return;
    };
    let plan = crate::manifest::package_plan_from_foreign(&recipe, &foss());
    let encoded = round_trip(serde_json::to_string(&plan), "a lowered plan encodes");
    let decoded = round_trip(
        PackagePlan::from_json_str(&encoded),
        "a lowered plan decodes",
    );
    assert_eq!(decoded, plan, "a lowered plan survives a JSON round trip");
    assert_eq!(recipe.dependencies.len(), plan.dependencies.len());
    for patch in &plan.build.patches {
        if patch.url.is_some() {
            assert!(
                !patch.filename.is_empty()
                    && patch.filename != "."
                    && patch.filename != ".."
                    && !patch.filename.contains(['/', '\\', '\0']),
                "remote patch filename {}",
                patch.filename
            );
        }
    }
    if format != crate::foreign::ForeignFormat::Spack {
        return;
    }
    for (dependency, intent) in recipe.dependencies.iter().zip(&plan.dependencies) {
        let Some(pin) = dependency.pin.as_deref() else {
            continue;
        };
        let field = pin.split_whitespace().next().unwrap_or(pin).trim();
        if field.contains('*') && !field.chars().any(|value| value.is_ascii_digit()) {
            assert!(
                intent.constraint.is_none(),
                "spack pin {field} is unconstrained, got {:?}",
                intent.constraint
            );
            continue;
        }
        let exact = if let Some(rest) = field.strip_prefix("==") {
            (!rest.starts_with('=')).then(|| format!("=={rest}"))
        } else if let Some(rest) = field.strip_prefix('=') {
            let plain = !rest.is_empty()
                && !rest.contains(':')
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_');
            plain.then(|| format!("=={rest}"))
        } else {
            None
        };
        if let Some(expected) = exact {
            assert_eq!(
                intent.constraint.as_deref(),
                Some(expected.as_str()),
                "spack pin {field}"
            );
        }
    }
}

/// `encode_purl_qualifier` writes `%` only as two hexadecimal digits.
fn purl_qualifier_is_hex(text: &str) {
    let encoded = crate::sbom_det::encode_purl_qualifier(text);
    let bytes = encoded.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'%' {
            assert!(
                bytes.get(index + 1).is_some_and(|next| hex_byte(*next))
                    && bytes.get(index + 2).is_some_and(|next| hex_byte(*next)),
                "qualifier escape in {encoded}"
            );
        }
    }
}

/// A recorded OSV name that leaves the scratch directory is refused.
fn recorded_name_stays_inside(scratch: &Scratch, text: &str) {
    let Some(line) = text.lines().next() else {
        return;
    };
    let file = line.trim();
    if file.is_empty() || file.len() > 512 {
        return;
    }
    let queries = serde_json::json!({
        "queries": [{"url": "https://api.osv.dev/v1/vulns/FUZZ-PATH", "file": file}]
    })
    .to_string();
    if scratch
        .write("osv/queries.json", queries.as_bytes())
        .is_err()
    {
        return;
    }
    let Some(dir) = scratch.resolve(b"osv") else {
        return;
    };
    let accepted = stays_inside(&dir, file.as_bytes());
    match crate::osv::load_recorded_osv(&dir) {
        Ok(_) => assert!(accepted, "recorded file {file:?} left its directory"),
        Err(error) => {
            if !accepted {
                assert!(error.contains("outside"), "{file:?}: {error}");
            }
        }
    }
}

fn foss() -> Toolchain {
    Toolchain {
        name: "foss".into(),
        version: "2026.1".into(),
    }
}

/// Feed `data` to the easyconfig parser as text and as a file in the scratch tree.
pub fn easyconfig(data: &[u8]) {
    let text = text_of(data);
    let _ = crate::eb_parse::version_field_to_req(text.lines().next().unwrap_or(""));
    if let Ok(recipe) = crate::eb_parse::resolve_easyconfig_str(&text) {
        let _ = crate::eb_parse::checksum_structure_findings(&recipe);
        let _ = crate::eb_parse::easyconfig_letter_dir(&recipe.name);
        let _ = crate::eb_parse::easyconfig_basename(
            &recipe.name,
            &recipe.version,
            &recipe.toolchain,
            recipe.versionsuffix.as_deref(),
        );
    }
    let _ = crate::eb_parse::resolve_easyconfig_str_for_arch(&text, "aarch64");
    let _ = crate::eb_parse::resolve_easyconfig_str_reporting(&text);
    let _ = crate::eb_parse::resolve_local_files(&text);
    let _ = crate::eb_parse::easyblock_sites(&text);
    with_scratch(|scratch| {
        if let Ok(path) = scratch.write("input.eb", text.as_bytes()) {
            let _ = crate::eb_parse::resolve_easyconfig_file(&path);
            let _ = crate::eb_parse::parse_easyconfig_file(&path);
        }
    });
}

/// Read `data` as easystack entries and write them back as an easystack.
pub fn easystack(data: &[u8]) {
    let text = text_of(data);
    for line in text.lines().take(32) {
        let label = line.trim();
        let _ = crate::easystack::filename_toolchain(label);
        let _ = crate::easystack::llvm_family_name(label);
        for family in crate::easystack::LLVM_FAMILY {
            let _ = crate::easystack::llvm_family_version(label, family);
        }
    }
    if let Ok(entries) = crate::easystack::parse_easystack_entries(&text) {
        let paths: Vec<&str> = entries.iter().map(|entry| entry.file.as_str()).collect();
        let written = crate::easystack::easystack_from_paths(&paths, &BTreeMap::new());
        let again = round_trip(
            crate::easystack::parse_easystack_entries(&written),
            "an easystack written by easystack_from_paths parses",
        );
        let files: Vec<&str> = again.iter().map(|entry| entry.file.as_str()).collect();
        assert_eq!(files, paths, "easystack entries survive a round trip");
    }
    let _ = crate::easystack::parse_easystack_written(&text);
}

/// Read `data` as a toolchain spec and as a foreign-format name.
pub fn cli(data: &[u8]) {
    let text = text_of(data);
    let spec = text.lines().next().unwrap_or(text.as_str());
    if let Ok(toolchain) = crate::cli_parse::parse_toolchain_spec(spec, "--toolchain") {
        assert!(!toolchain.name.is_empty(), "a parsed toolchain has a name");
        let rendered = if toolchain.version.is_empty() {
            toolchain.name.clone()
        } else {
            format!("{}/{}", toolchain.name, toolchain.version)
        };
        let again = round_trip(
            crate::cli_parse::parse_toolchain_spec(&rendered, "--toolchain"),
            "a parsed toolchain renders and parses again",
        );
        assert_eq!(again.name, toolchain.name);
        assert_eq!(again.version, toolchain.version);
    }
    let _ = crate::cli_parse::resolve_toolchain(None, None, Some(spec), true, "--toolchain");
    let _ = crate::cli_parse::resolve_toolchain(None, None, Some(spec), false, "toolchain");
    if let Some((name, version)) = spec.split_once('/') {
        let _ = crate::cli_parse::resolve_toolchain(
            Some(name),
            Some(version),
            None,
            true,
            "--toolchain",
        );
        let _ = crate::cli_parse::resolve_toolchain(
            Some(name),
            Some(version),
            Some(spec),
            false,
            "toolchain",
        );
    }
    let _ = crate::cli_parse::parse_foreign_format(spec.trim(), "--format");
}

/// Read `data` as an optimisation criterion and as a stack lock.
pub fn domain(data: &[u8]) {
    let text = text_of(data);
    for line in text.lines().take(32) {
        if let Ok(criterion) = Criterion::parse(line) {
            assert_eq!(Criterion::parse(criterion.as_str()), Ok(criterion));
            assert_eq!(criterion.to_string(), criterion.as_str());
        }
    }
    let _ =
        crate::domain::install_version_stem(text.lines().next(), text.lines().nth(1).unwrap_or(""));
    if let Ok(criterion) = Criterion::parse(&text) {
        assert_eq!(Criterion::parse(criterion.as_str()), Ok(criterion));
    }
    if let Ok(lock) = serde_json::from_str::<StackLock>(&text) {
        let encoded = round_trip(serde_json::to_string(&lock), "a stack lock encodes");
        let decoded: StackLock = round_trip(serde_json::from_str(&encoded), "a stack lock decodes");
        assert_eq!(decoded, lock, "a stack lock survives a JSON round trip");
        let _ = crate::easystack::lock_to_easystack(&lock, &BTreeMap::new());
    }
    if let Ok(candidate) = serde_json::from_str::<Candidate>(&text) {
        let _ = candidate.install_version_stem();
    }
}

/// Numeric fields of a dotted release, with a digit run past `u64` kept as `u64::MAX`.
///
/// `None` when `floor` is not only digits and dots, or when tokenizing it
/// does not yield those same numbers.
fn release_components(floor: &str) -> Option<Vec<u64>> {
    if floor.is_empty()
        || floor.starts_with('.')
        || floor.ends_with('.')
        || floor.contains("..")
        || !floor
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return None;
    }
    let mut components = Vec::new();
    for field in floor.split('.') {
        components.push(field.parse::<u64>().unwrap_or(u64::MAX));
    }
    if components.is_empty() {
        return None;
    }
    let parts = crate::version::parse_version_parts(floor);
    if parts.len() != components.len() {
        return None;
    }
    for (part, component) in parts.iter().zip(&components) {
        if !matches!(part, crate::version::Part::Num(value) if value == component) {
            return None;
        }
    }
    Some(components)
}

/// The series index whose component is `u64::MAX`, for one requirement kind.
fn open_ceiling_index(kind: &str, components: &[u64]) -> Option<usize> {
    let index = match kind {
        "tilde" if !components.is_empty() => {
            if components.len() >= 2 {
                1
            } else {
                0
            }
        }
        "caret" if !components.is_empty() => components
            .iter()
            .position(|component| *component != 0)
            .unwrap_or(components.len() - 1),
        "compatible" if components.len() >= 2 => components.len() - 2,
        "star" if !components.is_empty() => components.len() - 1,
        _ => return None,
    };
    (components[index] == u64::MAX).then_some(index)
}

/// Successor of the nearest component before `index` that is not `u64::MAX`.
fn earlier_successor(components: &[u64], index: usize) -> Option<String> {
    for at in (0..index).rev() {
        let Some(next) = components[at].checked_add(1) else {
            continue;
        };
        let mut bound = components[..=at].to_vec();
        bound[at] = next;
        return Some(
            bound
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join("."),
        );
    }
    None
}

/// Whether `version` and `{floor}.1` obey the open-series bound of `requirement`.
fn check_open_series(version: &str, floor: &str, kind: &str, requirement: &str) {
    let Some(components) = release_components(floor) else {
        return;
    };
    let Some(index) = open_ceiling_index(kind, &components) else {
        return;
    };
    let Ok(parsed) = crate::version::parse_requirement(requirement) else {
        return;
    };
    let bound = earlier_successor(&components, index);
    let matched = parsed.matches(version);
    if let Some(bound) = &bound {
        let above_floor = crate::version::cmp_version(version, floor) != std::cmp::Ordering::Less;
        let below_bound = crate::version::cmp_version(version, bound) == std::cmp::Ordering::Less;
        if above_floor && !below_bound {
            assert!(
                !matched,
                "open series admitted {version} for {requirement}, at or after {bound}"
            );
        }
        if matched {
            assert!(
                below_bound,
                "open series kept {version} for {requirement} at or after {bound}"
            );
        }
    }
    let later = format!("{floor}.1");
    let later_inside = match &bound {
        Some(bound) => crate::version::cmp_version(&later, bound) == std::cmp::Ordering::Less,
        None => true,
    };
    if later_inside && crate::version::cmp_version(&later, floor) != std::cmp::Ordering::Less {
        assert!(
            parsed.matches(&later),
            "open series dropped the later field of {later} for {requirement}"
        );
    }
}

/// An open `u64::MAX` series stays below the successor of the nearest earlier component that has one.
///
/// Earlier components that are also `u64::MAX` are not that successor.
/// A version inside the series keeps one later numeric field.
/// The check reads at most 32 non-empty lines.
fn open_series_bound(text: &str) {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(32)
        .collect();
    let floors: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|line| {
            release_components(line).is_some_and(|components| components.contains(&u64::MAX))
        })
        .collect();
    for version in &lines {
        for floor in &floors {
            for (kind, requirement) in [
                ("tilde", format!("~{floor}")),
                ("caret", format!("^{floor}")),
                ("compatible", format!("~={floor}")),
                ("star", format!("=={floor}.*")),
            ] {
                check_open_series(version, floor, kind, &requirement);
            }
        }
    }
}

/// Read `data` as two versions and as a requirement.
pub fn version(data: &[u8]) {
    let text = text_of(data);
    let mut lines = text.lines();
    let left = lines.next().unwrap_or("");
    let right = lines.next().unwrap_or(left);
    let third = lines.next().unwrap_or(left);
    let _ = crate::version::parse_version_parts(left);
    let _ = crate::version::parse_version_parts(right);
    let order = crate::version::cmp_version(left, right);
    assert_eq!(
        order,
        crate::version::cmp_version(right, left).reverse(),
        "cmp_version is antisymmetric"
    );
    assert_eq!(
        crate::version::cmp_version(left, left),
        std::cmp::Ordering::Equal
    );
    if crate::version::cmp_version(left, right) != std::cmp::Ordering::Greater
        && crate::version::cmp_version(right, third) != std::cmp::Ordering::Greater
    {
        assert_ne!(
            crate::version::cmp_version(left, third),
            std::cmp::Ordering::Greater,
            "cmp_version is transitive"
        );
    }
    for requirement in [
        right.to_string(),
        format!("^{right}"),
        format!("~{right}"),
        format!("~={right}"),
        format!("=={right}"),
    ] {
        let parsed = crate::version::parse_requirement(&requirement);
        let matched = crate::version::matches_req(left, &requirement);
        if let Ok(parsed) = parsed {
            assert_eq!(parsed.matches(left), matched);
        }
        let _ = crate::version::requirement_is_exact(&requirement);
    }
    open_series_bound(&text);
}

/// Read `data` as a modulerc, as text and as a file in the scratch tree.
pub fn modulerc(data: &[u8]) {
    let text = text_of(data);
    let aliases = crate::modulerc::parse_modulerc(&text);
    for alias in &aliases {
        assert!(!alias.full.is_empty(), "a modulerc alias names a module");
        assert!(
            !alias.alias.is_empty(),
            "a modulerc alias names its short form"
        );
    }
    let installed: BTreeSet<String> = aliases.iter().map(|alias| alias.full.clone()).collect();
    let applied = crate::modulerc::apply_modulerc(&installed, &aliases);
    assert!(applied.is_superset(&installed));
    assert_eq!(
        crate::modulerc::apply_modulerc(&applied, &aliases),
        applied,
        "apply_modulerc is idempotent"
    );
    with_scratch(|scratch| {
        if let Ok(path) = scratch.write("d/.modulerc.lua", text.as_bytes()) {
            let _ = crate::modulerc::load_modulerc(&path);
        }
    });
}

/// Read `data` as patch entries, a unified diff, and patch options.
pub fn patch(data: &[u8]) {
    let text = text_of(data);
    let entries = crate::patch_apply::patch_entries(&text);
    for entry in &entries {
        if let Some(opts) = entry.opts.as_deref() {
            let _ = crate::patch_apply::allowed_patch_opts(opts);
        }
    }
    let _ = crate::patch_apply::allowed_patch_opts(&text);
    let files = crate::patch_apply::patched_files(&text);
    with_scratch(|scratch| {
        let root = scratch.root();
        if let Some(level) = crate::patch_apply::guess_patch_level(&files, root) {
            assert!(
                patch_level_names_inside_file(&files, root, level),
                "patch level {level} names no file inside the scratch root"
            );
        }
        for (file, _) in &files {
            if file.starts_with('/') || file.contains(['\\', '\0']) {
                continue;
            }
            let parts: Vec<&str> = file.split('/').filter(|part| !part.is_empty()).collect();
            if parts.is_empty() || parts.contains(&"..") {
                continue;
            }
            let plain = vec![(parts.join("/"), false)];
            let dotted = vec![(format!("./{}", parts.join("/")), false)];
            let before = crate::patch_apply::guess_patch_level(&plain, root);
            let after = crate::patch_apply::guess_patch_level(&dotted, root);
            let dotted_is_file = root
                .canonicalize()
                .ok()
                .and_then(|base| {
                    base.join(format!("./{}", parts.join("/")))
                        .canonicalize()
                        .ok()
                        .map(|real| real.starts_with(&base) && real.is_file())
                })
                .unwrap_or(false);
            let expected = if dotted_is_file {
                Some(0)
            } else {
                before.map(|level| level + 1)
            };
            assert_eq!(
                after, expected,
                "a leading . component is one strip level for {file}"
            );
        }
        let prefix = "strip-prefix";
        if scratch.write("strip-target", b"x").is_ok()
            && !root.join(prefix).exists()
            && root.join("strip-target").is_file()
        {
            let plain = vec![(format!("{prefix}/strip-target"), false)];
            let dotted = vec![(format!("./{prefix}/strip-target"), false)];
            assert_eq!(crate::patch_apply::guess_patch_level(&plain, root), Some(1));
            assert_eq!(
                crate::patch_apply::guess_patch_level(&dotted, root),
                Some(2),
                "a leading . component is one strip level"
            );
        }
    });
}

/// Read `data` as a package URL and as a recorded OSV advisory.
pub fn osv(data: &[u8]) {
    let text = text_of(data);
    percent_escape_is_hex(&text);
    let _ = crate::osv::parse_purl(&text);
    with_scratch(|scratch| {
        let queries = serde_json::json!({
            "queries": [{"url": "https://api.osv.dev/v1/vulns/FUZZ-1", "file": "advisory.json"}]
        })
        .to_string();
        let written = scratch
            .write("osv/queries.json", queries.as_bytes())
            .and_then(|_| scratch.write("osv/advisory.json", bounded(data)));
        if written.is_err() {
            return;
        }
        let Some(dir) = scratch.resolve(b"osv") else {
            return;
        };
        if let Ok(client) = crate::osv::load_recorded_osv(&dir) {
            let _ = crate::osv::resolve_vulnerability("FUZZ-1", &client);
        }
        recorded_name_stays_inside(scratch, &text);
    });
}

/// Read `data` as a CycloneDX SBOM and as a stack lock that encodes one.
pub fn sbom(data: &[u8]) {
    let bytes = bounded(data);
    purl_qualifier_is_hex(&text_of(bytes));
    let _ = cyclonedx_bom::prelude::Bom::parse_from_json(bytes);
    if let Ok(lock) = serde_json::from_slice::<StackLock>(bytes) {
        let document = crate::sbom::lock_to_cyclonedx(&lock);
        let encoded = round_trip(serde_json::to_vec(&document), "a CycloneDX value encodes");
        round_trip(
            cyclonedx_bom::prelude::Bom::parse_from_json(encoded.as_slice()),
            "lock_to_cyclonedx writes a CycloneDX SBOM",
        );
    }
    let _ = crate::sbom_det::encode_purl_qualifier(&text_of(bytes));
}

/// Read `data` as a package plan and as a foreign recipe that lowers to one.
pub fn manifest(data: &[u8]) {
    let text = text_of(data);
    if let Ok(plan) = PackagePlan::from_json_str(&text) {
        let encoded = round_trip(serde_json::to_string(&plan), "a package plan encodes");
        let decoded = round_trip(
            PackagePlan::from_json_str(&encoded),
            "a package plan decodes",
        );
        assert_eq!(decoded, plan, "a package plan survives a JSON round trip");
    }
    if let Ok(recipe) = crate::pypi::parse_pypi_str(&text) {
        let plan = crate::manifest::package_plan_from_foreign(&recipe, &foss());
        let _ = serde_json::to_value(&plan);
    }
    lower_foreign(crate::foreign::ForeignFormat::Pypi, &text);
    lower_foreign(crate::foreign::ForeignFormat::Spack, &text);
    lower_foreign(crate::foreign::ForeignFormat::Cran, &text);
    lower_foreign(crate::foreign::ForeignFormat::Cargo, &text);
}

/// Read `data` as a Spack `package.py`.
pub fn spack(data: &[u8]) {
    let text = text_of(data);
    let _ = crate::spack_syntax::parse_spack_syntax(&text);
    lower_foreign(crate::foreign::ForeignFormat::Spack, &text);
}

/// Read `data` as a Python version and as a recipe with wheel checksums.
pub fn wheel(data: &[u8]) {
    let text = text_of(data);
    let _ = crate::wheel_tags::cpython_tag(&text);
    let retag = crate::wheel_tags::retag_wheel_checksums(&text, "cp313", "cp314");
    let _ = crate::wheel_tags::retag_residuals(&retag, "3.13.1", "3.14.0");
    let _ = crate::wheel_tags::has_empty_entry(&text, "checksums");
}

/// Read `data` as PyPI metadata and as one PEP 508 requirement.
pub fn pypi(data: &[u8]) {
    let text = text_of(data);
    let _ = crate::pypi::parse_pypi_str(&text);
    pin_after_extras_kept(&text);
    let _ = crate::pypi::parse_pep508(&text);
    lower_foreign(crate::foreign::ForeignFormat::Pypi, &text);
}

/// Read `data` as CRAN metadata and lower a parsed recipe to a package plan.
pub fn cran(data: &[u8]) {
    let text = text_of(data);
    let _ = crate::cran::parse_cran_str(&text);
    lower_foreign(crate::foreign::ForeignFormat::Cran, &text);
}

/// Read `data` as Cargo metadata and lower a parsed recipe to a package plan.
pub fn cargo(data: &[u8]) {
    let text = text_of(data);
    let _ = crate::cargo::parse_cargo_str(&text);
    lower_foreign(crate::foreign::ForeignFormat::Cargo, &text);
}

/// Emit the next generation of `data` and parse the emitted easyconfig.
pub fn emit(data: &[u8]) {
    let text = text_of(data);
    let params = EmitParams {
        toolchain: foss(),
        version: None,
        dep_versions: HashMap::new(),
        dep_toolchains: HashMap::new(),
        dep_versionsuffixes: HashMap::new(),
        source_checksum: None,
        hierarchy: Vec::new(),
    };
    if let Ok(emitted) = crate::eb_emit::emit_next_generation(&text, &params) {
        let _ = crate::eb_parse::resolve_easyconfig_str(&emitted.text);
        assert!(
            !emitted.filename.contains(['/', '\\', '\0']),
            "an emitted filename is one segment"
        );
    }
    let _ = crate::eb_emit::easyconfig_filename(&text, "1.0", &foss(), None);
    let _ = crate::eb_emit::upsert_raw_assignment(&text, "version", "'2.0'");
}

/// Read `data` as a path inside the scratch tree and open it only through the gate.
pub fn scratch(data: &[u8]) {
    let rel = bounded(data);
    let rel = rel.strip_suffix(b"\n").unwrap_or(rel);
    with_scratch(|tree| {
        let accepted = stays_inside(tree.root(), rel);
        if rel.contains(&0) || rel.first() == Some(&b'/') {
            assert!(!accepted, "a NUL byte or an absolute path is refused");
        }
        if let Some(path) = tree.resolve(rel) {
            if let Ok(real) = path.canonicalize() {
                assert!(
                    real.starts_with(tree.root()),
                    "an accepted path resolves inside the scratch root"
                );
            }
            let _ = tree.read(rel);
            let _ = crate::eb_parse::resolve_easyconfig_file(&path);
        }
    });
}

/// Seeds of the `progress` target, kept in source.
const PROGRESS_SEEDS: &[&[u8]] = &[
    b"\x06\x00\x00\x01\x01\x02\x01\x00\x02\x00\x04\x00\x01",
    b"\x04\x08\x00\x09\x00\x00\x01\x00\x02",
    b"\x05\x02\x00\x00\x01\x00\x02\x00\x04\x00\x08",
    b"\x03\x07\x00\x05\x01\x00\x02",
    br#"{"schema_version":1,"graph_sha256":"","running":{"L1":{"worker":"w1","since":"2026-01-01T00:00:00Z"}},"done":{"L0":{"worker":"w1","seconds":9}},"failed":{"L2":{"worker":"w2"}},"retries":{"L2":1}}"#,
    br#"{"schema_version":1,"graph_sha256":"","running":{"ghost":{"worker":"w1","since":"2026-01-01T00:00:00Z"}},"failed":{"other":{"worker":"w2"}},"retries":{"ghost":3}}"#,
];

fn progress_task(i: usize, needs: Vec<String>, exclusive: bool) -> crate::schedule::Task {
    let id = format!("L{i}");
    crate::schedule::Task {
        id: id.clone(),
        kind: crate::schedule::TaskKind::Line,
        line: None,
        module: id.clone(),
        text: String::new(),
        modules: Vec::new(),
        weight: 1,
        inodes: 1,
        needs,
        exclusive,
        cpu: false,
    }
}

fn check_progress(graph: &crate::schedule::TaskGraph, state: &crate::schedule::RunState) {
    use crate::schedule::{Limits, Next, Progress, ProgressStatus};
    let before = state.clone();
    let report = match state.progress(graph) {
        Ok(report) => report,
        Err(error) => panic!("progress refused an acyclic graph: {error}"),
    };
    assert_eq!(*state, before, "progress leaves the state as it was");
    assert_eq!(report.total, graph.tasks.len());
    assert_eq!(report.tasks.len(), graph.tasks.len());
    assert_eq!(report.counts.total(), report.total);
    let frontier = match state.frontier(graph) {
        Ok(frontier) => frontier,
        Err(error) => panic!("frontier refused an acyclic graph: {error}"),
    };
    let ready: BTreeSet<usize> = frontier.ready.iter().map(|c| c.task).collect();
    for (i, (task, entry)) in graph.tasks.iter().zip(&report.tasks).enumerate() {
        let id = &task.id;
        assert_eq!(&entry.id, id);
        assert_eq!(entry.status == ProgressStatus::Ready, ready.contains(&i));
        let open = !state.done.contains_key(id)
            && !state.running.contains_key(id)
            && !state.failed.contains_key(id);
        let mut seen = BTreeSet::new();
        let mut pending: Vec<&str> = task.needs.iter().map(String::as_str).collect();
        let mut behind = false;
        while let Some(need) = pending.pop() {
            if !seen.insert(need) {
                continue;
            }
            if state.failed.contains_key(need) {
                behind = true;
                break;
            }
            if !state.done.contains_key(need) {
                let next = &graph.tasks[frontier.index[need]];
                pending.extend(next.needs.iter().map(String::as_str));
            }
        }
        assert_eq!(entry.status == ProgressStatus::Blocked, open && behind);
        assert_eq!(entry.retries, state.retries.get(id).copied().unwrap_or(0));
    }
    let mut probe = state.clone();
    let limits = Limits {
        workers: graph.tasks.len() + state.running.len() + 1,
        inode_budget: None,
    };
    if !state.running.values().any(|held| held.worker == "probe") {
        match probe.next(graph, limits, "probe", "2026-01-01T00:00:00Z") {
            Ok(Next::Start { task, .. }) => assert!(ready.contains(&task)),
            Ok(_) => assert!(ready.is_empty()),
            Err(error) => panic!("next refused an acyclic graph: {error}"),
        }
    }
    let encoded = round_trip(serde_json::to_string(&report), "progress encodes");
    let decoded: Progress = round_trip(serde_json::from_str(&encoded), "progress decodes");
    assert_eq!(decoded, report);
    assert_eq!(report.lines().len(), report.total);
}

/// Build a task graph and a run state from `data` and check the progress report.
pub fn progress(data: &[u8]) {
    use crate::schedule::{Ended, Held, RunState, TaskGraph};
    let data = bounded(data);
    if let Ok(state) = serde_json::from_slice::<RunState>(data) {
        let graph = TaskGraph {
            tasks: (0..6)
                .map(|i| {
                    let needs = if i == 0 {
                        Vec::new()
                    } else {
                        vec![format!("L{}", (i - 1) / 2)]
                    };
                    progress_task(i, needs, i == 5)
                })
                .collect(),
        };
        check_progress(&graph, &state);
        return;
    }
    let n = usize::from(data.first().copied().unwrap_or(0) % 12);
    let byte = |at: usize| data.get(at).copied().unwrap_or(0);
    let mut tasks = Vec::with_capacity(n);
    let mut state = RunState::default();
    for i in 0..n {
        let flags = byte(1 + 2 * i);
        let edges = byte(2 + 2 * i);
        let needs = (0..i)
            .filter(|&j| edges & (1 << (j % 8)) != 0)
            .map(|j| format!("L{j}"))
            .collect();
        tasks.push(progress_task(i, needs, flags & 0x08 != 0));
        let id = format!("L{i}");
        let ended = Ended {
            worker: "w1".to_string(),
            seconds: (flags & 0x10 != 0).then_some(u64::from(edges)),
        };
        if flags & 0x01 != 0 {
            state.running.insert(
                id.clone(),
                Held {
                    worker: "w1".to_string(),
                    since: "2026-01-01T00:00:00Z".to_string(),
                    ..Held::default()
                },
            );
        }
        if flags & 0x02 != 0 {
            state.failed.insert(id.clone(), ended.clone());
        }
        if flags & 0x04 != 0 {
            state.done.insert(id.clone(), ended);
        }
        if flags >> 5 != 0 {
            state.retries.insert(id, u32::from(flags >> 5));
        }
    }
    check_progress(&TaskGraph { tasks }, &state);
}

/// The mutation count `replay` runs.
///
/// `EB_STACK_FUZZ_LIMIT` sets it. An unset, unreadable, zero, or too large
/// value gives `DEFAULT_LIMIT`.
pub fn fuzz_limit() -> usize {
    std::env::var("EB_STACK_FUZZ_LIMIT")
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|limit| (1..=MAX_LIMIT).contains(limit))
        .unwrap_or(DEFAULT_LIMIT)
}

/// A xorshift64* generator.
pub struct Rng(u64);

impl Rng {
    /// A generator that starts from `seed`, or from `SEED` when `seed` is zero.
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 { SEED } else { seed })
    }

    /// The next 64 random bits.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() % bound as u64) as usize
        }
    }
}

const INTERESTING: &[u8] = b"\0\n\r\t '\"\\/.,:=[]{}()%+-#@<>";

/// One deterministic mutation of `input`.
pub fn mutate(input: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut out = bounded(input).to_vec();
    let edits = 1 + rng.below(8);
    for _ in 0..edits {
        match rng.below(5) {
            0 if !out.is_empty() => {
                let at = rng.below(out.len());
                out[at] ^= 1 << rng.below(8);
            }
            1 if !out.is_empty() => {
                let at = rng.below(out.len());
                out[at] = INTERESTING[rng.below(INTERESTING.len())];
            }
            2 if out.len() < MAX_INPUT => {
                let at = rng.below(out.len() + 1);
                out.insert(at, INTERESTING[rng.below(INTERESTING.len())]);
            }
            3 if !out.is_empty() => {
                let at = rng.below(out.len());
                out.remove(at);
            }
            _ => {
                let at = rng.below(out.len() + 1);
                out.truncate(at);
            }
        }
    }
    out
}

/// The inputs `replay` feeds one target: its corpus, the empty input, then
/// `limit` mutations drawn from the corpus.
pub fn inputs(target: &Target, limit: usize) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = target.corpus.iter().map(|entry| entry.to_vec()).collect();
    out.push(Vec::new());
    let mut rng = Rng::new(SEED);
    let seeds = out.len();
    for step in 0..limit.min(MAX_LIMIT) {
        let base = out[step % seeds].clone();
        out.push(mutate(&base, &mut rng));
    }
    out
}

/// Run `target` on `inputs(target, limit)` and return how many inputs ran.
pub fn replay(target: &Target, limit: usize) -> usize {
    let inputs = inputs(target, limit);
    for input in &inputs {
        (target.run)(input);
    }
    inputs.len()
}
