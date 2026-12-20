//! CPython wheel tags in filename-keyed checksums across a Python retarget.
//!
//! A recipe that installs a binary wheel names it with a CPython tag
//! (``torch-2.9.1%2Bcpu-cp313-cp313-manylinux_2_28_x86_64.whl``). When the
//! source is built from ``cp%(pymajver)s%(pyminver)s``, a bump that moves
//! Python from 3.13 to 3.14 makes EasyBuild download the ``cp314`` wheel, while
//! a checksum dict keyed by file name still names the ``cp313`` file and its
//! digest. EasyBuild then finds no checksum for the file it fetched, or the
//! wrong one. ``retag_wheel_checksums`` renames those keys to the new tag and
//! empties their digests, so the stale digest cannot pass for the new file;
//! ``fill_wheel_checksums`` writes the new digests from the package index or
//! the downloaded wheel.

use crate::package::{Residual, ResidualSeverity, ResidualStage};
use crate::registry::RegistryClient;
use regex::Regex;

/// Residual id prefix for a checksum key renamed by the Python retarget. The
/// rest of the id is the new key, as written in the recipe.
pub const RETAGGED_RESIDUAL_PREFIX: &str = "python-wheel-checksum:";

/// EasyBuild templates that put the Python version into a file name.
const PYTHON_TEMPLATES: [&str; 4] = [
    "%(pymajver)s",
    "%(pyminver)s",
    "%(pyshortver)s",
    "%(pyver)s",
];

/// ``cp313`` for Python ``3.13.1``. ``None`` when the version has no minor part.
pub fn cpython_tag(version: &str) -> Option<String> {
    let mut parts = version.trim().split('.');
    let major = parts.next()?.trim();
    let minor = parts.next()?.trim();
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    (numeric(major) && numeric(minor)).then(|| format!("cp{major}{minor}"))
}

/// One checksum-dict entry whose key names a wheel for the old Python.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WheelChecksum {
    /// The key as the source recipe wrote it.
    pub old_key: String,
    /// The key for the new Python, or the old key when it was kept.
    pub new_key: String,
    /// The digest the source recipe stated for the old file.
    pub old_digest: String,
}

/// What ``retag_wheel_checksums`` did to a recipe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WheelRetag {
    /// The recipe text after the rename.
    pub text: String,
    /// Keys renamed to the new tag, with their digests emptied.
    pub renamed: Vec<WheelChecksum>,
    /// Keys left as they were because the recipe names the old tag
    /// literally elsewhere, so the file it downloads did not change.
    pub kept: Vec<WheelChecksum>,
}

fn keyed_digest_pattern() -> Option<Regex> {
    Regex::new(
        r#"(?P<kq>['"])(?P<key>[^'"\n]+)['"](?P<sep>\s*:\s*)(?P<vq>['"])(?P<digest>[0-9a-fA-F]{64})['"]"#,
    )
    .ok()
}

fn tag_pattern(tag: &str) -> Option<Regex> {
    Regex::new(&format!(
        r"(^|[^0-9A-Za-z]){}([^0-9]|$)",
        regex::escape(tag)
    ))
    .ok()
}

/// Rename filename-keyed checksums from ``old_tag`` to ``new_tag``.
///
/// Only a recipe that builds a file name from a Python template is touched:
/// a key that names the old tag then names a file EasyBuild no longer
/// downloads. A recipe that also spells the old tag outside checksum keys
/// pins that wheel by name, and its keys are reported as kept instead.
pub fn retag_wheel_checksums(text: &str, old_tag: &str, new_tag: &str) -> WheelRetag {
    let mut result = WheelRetag {
        text: text.to_string(),
        ..WheelRetag::default()
    };
    if old_tag == new_tag {
        return result;
    }
    let Some(entry) = keyed_digest_pattern() else {
        return result;
    };
    let Some(tag) = tag_pattern(old_tag) else {
        return result;
    };
    let stale: Vec<(String, String)> = entry
        .captures_iter(text)
        .filter(|caps| tag.is_match(&caps["key"]))
        .map(|caps| (caps["key"].to_string(), caps["digest"].to_string()))
        .collect();
    if stale.is_empty() {
        return result;
    }
    let outside_keys = entry.replace_all(text, |caps: &regex::Captures| {
        if tag.is_match(&caps["key"]) {
            String::new()
        } else {
            caps[0].to_string()
        }
    });
    let templated = PYTHON_TEMPLATES
        .iter()
        .any(|template| text.contains(template));
    if !templated || tag.is_match(&outside_keys) {
        result.kept = stale
            .into_iter()
            .map(|(key, digest)| WheelChecksum {
                new_key: key.clone(),
                old_key: key,
                old_digest: digest,
            })
            .collect();
        return result;
    }
    result.text = entry
        .replace_all(text, |caps: &regex::Captures| {
            let key = &caps["key"];
            if !tag.is_match(key) {
                return caps[0].to_string();
            }
            let new_key = retag(key, &tag, new_tag);
            result.renamed.push(WheelChecksum {
                old_key: key.to_string(),
                new_key: new_key.clone(),
                old_digest: caps["digest"].to_string(),
            });
            format!(
                "{kq}{new_key}{kq}{sep}{vq}{vq}",
                kq = &caps["kq"],
                sep = &caps["sep"],
                vq = &caps["vq"],
            )
        })
        .into_owned();
    result
}

fn retag(key: &str, tag: &Regex, new_tag: &str) -> String {
    // Each match consumes its neighbours, so `cp313-cp313` needs two passes.
    let mut current = key.to_string();
    loop {
        let next = tag
            .replace_all(&current, |caps: &regex::Captures| {
                format!("{}{new_tag}{}", &caps[1], &caps[2])
            })
            .into_owned();
        if next == current {
            return current;
        }
        current = next;
    }
}

/// Residuals for a retag: one blocking entry per renamed key, until its
/// digest is written, and one judgment entry per key kept on the old tag.
pub fn retag_residuals(retag: &WheelRetag, old_python: &str, new_python: &str) -> Vec<Residual> {
    let mut residuals = Vec::new();
    for entry in &retag.renamed {
        residuals.push(Residual {
            id: format!("{RETAGGED_RESIDUAL_PREFIX}{}", entry.new_key),
            stage: ResidualStage::Emit,
            category: "checksum".into(),
            severity: ResidualSeverity::Blocking,
            summary: format!(
                "Python {old_python} -> {new_python} renames wheel {} to {}; its checksum is \
                 empty until the new file's digest is written (--fetch-checksums)",
                entry.old_key, entry.new_key
            ),
            evidence: Some(format!(
                "stale digest for {}: {}",
                entry.old_key, entry.old_digest
            )),
            provenance: None,
        });
    }
    for entry in &retag.kept {
        residuals.push(Residual {
            id: format!("python-wheel-tag:{}", entry.old_key),
            stage: ResidualStage::Emit,
            category: "checksum".into(),
            severity: ResidualSeverity::Judgment,
            summary: format!(
                "wheel {} is tagged for Python {old_python}, but the recipe now depends on \
                 Python {new_python}",
                entry.old_key
            ),
            evidence: None,
            provenance: None,
        });
    }
    residuals
}

/// Where a wheel's digest came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WheelDigest {
    /// SHA-256 of the wheel.
    pub sha256: String,
    /// The index page or the file URL that gave it.
    pub url: String,
}

/// Find the SHA-256 of ``filename`` under one of ``bases``.
///
/// Each base is tried as a PEP 503 index first: the project page
/// ``<base>/<project>/`` links each file with a ``#sha256=`` fragment, as
/// binary wheel indexes and PyPI's simple index do, which saves downloading a
/// wheel of hundreds of megabytes. Failing that, the wheel is downloaded from
/// ``<base>/<filename>`` and hashed. Errors are returned in the order met.
pub fn wheel_digest(
    filename: &str,
    bases: &[String],
    client: &dyn RegistryClient,
) -> Result<WheelDigest, Vec<String>> {
    let mut errors = Vec::new();
    let spellings = filename_spellings(filename);
    let project = project_name(filename);
    for base in bases {
        let base = base.trim_end_matches('/');
        if let Some(project) = project.as_deref() {
            let index = format!("{base}/{project}/");
            match client.get(&index) {
                Ok(body) => {
                    let page = String::from_utf8_lossy(&body);
                    if let Some(sha256) = index_digest(&page, &spellings) {
                        return Ok(WheelDigest { sha256, url: index });
                    }
                    errors.push(format!("{index}: no sha256 link for {filename}"));
                }
                Err(error) => errors.push(error.to_string()),
            }
        }
        let url = format!("{base}/{filename}");
        match client.get(&url) {
            Ok(bytes) if !bytes.is_empty() => {
                return Ok(WheelDigest {
                    sha256: sha256_hex(&bytes),
                    url,
                });
            }
            Ok(_) => errors.push(format!("{url}: empty body")),
            Err(error) => errors.push(error.to_string()),
        }
    }
    if bases.is_empty() {
        errors.push("no source_urls entry to look the wheel up under".into());
    }
    Err(errors)
}

fn filename_spellings(filename: &str) -> Vec<String> {
    let mut spellings = vec![filename.to_string()];
    for (from, to) in [("%2B", "+"), ("%2b", "+"), ("+", "%2B")] {
        if filename.contains(from) {
            let other = filename.replace(from, to);
            if !spellings.contains(&other) {
                spellings.push(other);
            }
        }
    }
    spellings
}

/// PEP 503 project name: the distribution part of a wheel file name,
/// lower-cased with runs of ``-``, ``_`` and ``.`` folded to one ``-``.
fn project_name(filename: &str) -> Option<String> {
    let distribution = filename.split('-').next()?.trim();
    if distribution.is_empty() {
        return None;
    }
    let mut name = String::new();
    let mut separator = false;
    for ch in distribution.chars() {
        if matches!(ch, '-' | '_' | '.') {
            separator = true;
            continue;
        }
        if separator && !name.is_empty() {
            name.push('-');
        }
        separator = false;
        name.push(ch.to_ascii_lowercase());
    }
    (!name.is_empty()).then_some(name)
}

fn index_digest(page: &str, spellings: &[String]) -> Option<String> {
    for spelling in spellings {
        let pattern = format!(
            r#"(?:^|[/"'=]){}#sha256=(?P<digest>[0-9a-fA-F]{{64}})"#,
            regex::escape(spelling)
        );
        let Ok(re) = Regex::new(&pattern) else {
            continue;
        };
        if let Some(caps) = re.captures(page) {
            return Some(caps["digest"].to_ascii_lowercase());
        }
    }
    None
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// ``source_urls`` entries in ``text``, the list nearest before ``position`` first.
///
/// An extension's own ``source_urls`` sits in its options dict, ahead of its
/// ``checksums``, so the closest preceding list is the one EasyBuild uses for
/// that file. The recipe-level list and any others follow as fallbacks.
pub fn source_url_bases(text: &str, position: usize) -> Vec<String> {
    let Some(lists) = Regex::new(r#"['"]?source_urls['"]?\s*[:=]\s*\[(?P<body>[^\]]*)\]"#).ok()
    else {
        return Vec::new();
    };
    let Some(quoted) = Regex::new(r#"['"](?P<url>[a-z][a-z0-9+.-]*://[^'"]+)['"]"#).ok() else {
        return Vec::new();
    };
    let mut found: Vec<(usize, Vec<String>)> = lists
        .captures_iter(text)
        .map(|caps| {
            let start = caps.get(0).map(|m| m.start()).unwrap_or(0);
            let urls = quoted
                .captures_iter(&caps["body"])
                .map(|url| url["url"].to_string())
                .filter(|url| !url.contains("%("))
                .collect();
            (start, urls)
        })
        .collect();
    found.sort_by_key(|(start, _)| {
        if *start <= position {
            (0, position - start)
        } else {
            (1, start - position)
        }
    });
    let mut bases = Vec::new();
    for (_, urls) in found {
        for url in urls {
            if !bases.contains(&url) {
                bases.push(url);
            }
        }
    }
    bases
}

/// One renamed key ``fill_wheel_checksums`` looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WheelFill {
    /// The renamed key.
    pub key: String,
    /// The digest and where it came from, or every error met.
    pub result: Result<WheelDigest, Vec<String>>,
}

/// Write the digest of every renamed key in ``keys`` into ``text``.
///
/// A key whose entry is no longer empty is skipped. Returns the new text and
/// one ``WheelFill`` per key looked up.
pub fn fill_wheel_checksums(
    text: &str,
    keys: &[String],
    client: &dyn RegistryClient,
) -> (String, Vec<WheelFill>) {
    let mut text = text.to_string();
    let mut fills = Vec::new();
    for key in keys {
        let Some(position) = empty_entry_position(&text, key) else {
            continue;
        };
        let bases = source_url_bases(&text, position);
        let result = wheel_digest(key, &bases, client);
        if let Ok(digest) = &result {
            text = write_empty_entry(&text, key, &digest.sha256);
        }
        fills.push(WheelFill {
            key: key.clone(),
            result,
        });
    }
    (text, fills)
}

fn empty_entry_pattern(key: &str) -> Option<Regex> {
    Regex::new(&format!(
        r#"(?P<head>['"]{}['"]\s*:\s*)(?P<vq>['"])['"]"#,
        regex::escape(key)
    ))
    .ok()
}

/// Whether ``text`` still keys an empty checksum by ``key``.
pub fn has_empty_entry(text: &str, key: &str) -> bool {
    empty_entry_position(text, key).is_some()
}

fn empty_entry_position(text: &str, key: &str) -> Option<usize> {
    empty_entry_pattern(key)?.find(text).map(|m| m.start())
}

fn write_empty_entry(text: &str, key: &str, digest: &str) -> String {
    let Some(pattern) = empty_entry_pattern(key) else {
        return text.to_string();
    };
    pattern
        .replace(text, |caps: &regex::Captures| {
            format!("{}{vq}{digest}{vq}", &caps["head"], vq = &caps["vq"])
        })
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::MapClient;

    const TORCH: &str = "_torch_wheel_pyver = 'cp%(pymajver)s%(pyminver)s-cp%(pymajver)s%(pyminver)s'\n\
        exts_list = [\n    ('torch', '2.9.1+cpu', {\n        \
        'source_urls': ['https://download.pytorch.org/whl/cpu'],\n        \
        'checksums': [{\n            \
        'torch-2.9.1%2Bcpu-cp313-cp313-manylinux_2_28_aarch64.whl':\n                \
        '3e532e553b37ee859205a9b2d1c7977fd6922f53bbb1b9bfdd5bdc00d1a60ed4',\n            \
        'torch-2.9.1%2Bcpu-cp313-cp313-manylinux_2_28_x86_64.whl':\n                \
        '39b3dff6d8fba240ae0d1bede4ca11c2531ae3b47329206512d99e17907ff74b',\n        }],\n    }),\n]\n";

    #[test]
    fn cpython_tags_take_major_and_minor() {
        assert_eq!(cpython_tag("3.13.1").as_deref(), Some("cp313"));
        assert_eq!(cpython_tag("3.14.2").as_deref(), Some("cp314"));
        assert_eq!(cpython_tag("3"), None);
        assert_eq!(cpython_tag("system"), None);
    }

    #[test]
    fn templated_wheel_keys_move_to_the_new_tag_with_empty_digests() {
        let retag = retag_wheel_checksums(TORCH, "cp313", "cp314");
        assert_eq!(retag.renamed.len(), 2, "{retag:?}");
        assert!(retag.kept.is_empty());
        assert!(!retag.text.contains("cp313-"), "{}", retag.text);
        assert!(!retag.text.contains("3e532e55"), "{}", retag.text);
        assert!(retag.text.contains(
            "'torch-2.9.1%2Bcpu-cp314-cp314-manylinux_2_28_x86_64.whl':\n                ''"
        ));
    }

    #[test]
    fn a_literally_pinned_wheel_is_kept_and_reported() {
        let text = TORCH.replace(
            "cp%(pymajver)s%(pyminver)s-cp%(pymajver)s%(pyminver)s",
            "cp313-cp313",
        );
        let retag = retag_wheel_checksums(&text, "cp313", "cp314");
        assert!(retag.renamed.is_empty());
        assert_eq!(retag.kept.len(), 2);
        assert_eq!(retag.text, text);
        let residuals = retag_residuals(&retag, "3.13.1", "3.14.2");
        assert!(residuals
            .iter()
            .all(|residual| residual.severity == ResidualSeverity::Judgment));
    }

    #[test]
    fn the_index_link_digest_is_used_before_a_download() {
        let retag = retag_wheel_checksums(TORCH, "cp313", "cp314");
        let keys: Vec<String> = retag.renamed.iter().map(|e| e.new_key.clone()).collect();
        let x86 = "88adf5157db5da1d54b1c9fe4a6c1d20ceef00e75d854e206a87dbf69e3037dc";
        let mut client = MapClient::default();
        client.pages.insert(
            "https://download.pytorch.org/whl/cpu/torch/".into(),
            format!(
                "<a href=\"https://download-r2.pytorch.org/whl/cpu/torch-2.9.1%2Bcpu-cp314-cp314-manylinux_2_28_x86_64.whl#sha256={x86}\">x</a>\n"
            )
            .into_bytes(),
        );
        client.pages.insert(
            "https://download.pytorch.org/whl/cpu/torch-2.9.1%2Bcpu-cp314-cp314-manylinux_2_28_aarch64.whl"
                .into(),
            b"aarch64 wheel".to_vec(),
        );
        let (text, fills) = fill_wheel_checksums(&retag.text, &keys, &client);
        assert_eq!(fills.len(), 2);
        assert!(fills.iter().all(|fill| fill.result.is_ok()), "{fills:?}");
        assert!(text.contains(x86), "{text}");
        assert!(text.contains(&sha256_hex(b"aarch64 wheel")), "{text}");
        assert!(!text.contains("''"), "{text}");
    }
}
