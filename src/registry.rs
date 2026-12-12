//! Fetch writes a dump. SAT and tests only read dumps.
//!
//! A registry name hits Warehouse / CRAN / crates.io once and materializes
//! the JSON (and sdist, when present) under `ingest/<format>/`. Replaying
//! `--source` on that dump is offline.

use crate::foreign::ForeignFormat;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// HTTP GET used by name-mode ingest. Tests inject a map; the CLI uses ureq.
pub trait RegistryClient {
    /// Fetch `url` as bytes.
    fn get(&self, url: &str) -> Result<Vec<u8>, RegistryError>;
}

/// In-memory client. `cargo test` never leaves this map.
#[derive(Debug, Default)]
pub struct MapClient {
    /// Exact URL to body.
    pub pages: BTreeMap<String, Vec<u8>>,
}

impl RegistryClient for MapClient {
    fn get(&self, url: &str) -> Result<Vec<u8>, RegistryError> {
        self.pages
            .get(url)
            .cloned()
            .ok_or_else(|| RegistryError::Missing(url.to_string()))
    }
}

/// curl's User-Agent. mpich.org answers 403 to anything else.
const HTTP_USER_AGENT: &str = "curl/8.5.0";
const HTTP_REDIRECTS: u32 = 10;
const HTTP_CONNECT_TIMEOUT_SECS: u64 = 15;
const HTTP_READ_TIMEOUT_SECS: u64 = 60;
/// Longest one `get` may take from name lookup to the last byte of the
/// body, redirects included. The per-read limit restarts on every read, so
/// without this a host that sends a few bytes a minute holds the caller
/// for as long as it likes.
const HTTP_TOTAL_TIMEOUT_SECS: u64 = 600;
const HTTP_MAX_BODY_BYTES: u64 = 256 * 1024 * 1024;

/// Live HTTPS client. Not used by the default test gate.
#[derive(Debug, Default)]
pub struct UreqClient;

impl RegistryClient for UreqClient {
    fn get(&self, url: &str) -> Result<Vec<u8>, RegistryError> {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .max_redirects(HTTP_REDIRECTS)
            .timeout_connect(Some(std::time::Duration::from_secs(
                HTTP_CONNECT_TIMEOUT_SECS,
            )))
            .timeout_per_read(Some(std::time::Duration::from_secs(HTTP_READ_TIMEOUT_SECS)))
            .timeout_global(Some(std::time::Duration::from_secs(
                HTTP_TOTAL_TIMEOUT_SECS,
            )))
            // A request that starts on https does not follow a redirect to
            // http. A request for an http URL is the caller's choice.
            .https_only(url.starts_with("https://"))
            .build()
            .into();
        let mut request = agent.get(url).header("User-Agent", HTTP_USER_AGENT);
        // The GitHub API allows 60 anonymous requests an hour; a token from
        // the environment lifts that for release listings. It is sent to
        // api.github.com only.
        if url.starts_with("https://api.github.com/") {
            if let Some(token) = std::env::var("GITHUB_TOKEN")
                .ok()
                .or_else(|| std::env::var("GH_TOKEN").ok())
                .filter(|t| !t.is_empty())
            {
                request = request.header("Authorization", format!("Bearer {token}"));
            }
        }
        let response = request
            .call()
            .map_err(|error| RegistryError::Fetch(format!("{url}: {error}")))?;
        let mut body = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(HTTP_MAX_BODY_BYTES + 1)
            .read_to_end(&mut body)
            .map_err(|error| RegistryError::Fetch(format!("{url}: {error}")))?;
        if body.len() as u64 > HTTP_MAX_BODY_BYTES {
            return Err(RegistryError::Fetch(format!(
                "{url}: response exceeds {HTTP_MAX_BODY_BYTES} bytes"
            )));
        }
        Ok(body)
    }
}

/// Paths written by a name-mode fetch.
#[derive(Debug, Clone)]
pub struct MaterializedIngest {
    /// Frozen registry document SAT will parse.
    pub dump: PathBuf,
    /// Extracted sdist/crate tree, when a source archive was fetched.
    pub source_tree: Option<PathBuf>,
}

/// Why a name-mode fetch failed.
#[derive(Debug, Error)]
pub enum RegistryError {
    /// The test map (or the live host) has no body for this URL.
    #[error("registry missing {0}")]
    Missing(String),
    /// The live GET failed.
    #[error("registry fetch: {0}")]
    Fetch(String),
    /// The dump could not be parsed enough to name the file.
    #[error("registry parse: {0}")]
    Parse(String),
    /// Writing the dump or sdist failed.
    #[error("registry io {0}: {1}")]
    Io(PathBuf, #[source] std::io::Error),
}

/// True when `--source` is a registry name, not a dump file.
pub fn is_registry_name(source: &Path) -> bool {
    // `tqdm==4.67.1` is a name with a version, not a path.
    !source.exists()
        && source
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)))
        && source.components().count() == 1
}

/// A registry name, and the version it pins when it pins one.
///
/// `tqdm==4.67.1` asks for the release a site actually carries rather than
/// whatever is newest today, which is what regenerating an existing recipe
/// needs, and what makes the same command produce the same recipe tomorrow.
pub fn split_name_and_version(source: &str) -> (&str, Option<&str>) {
    for separator in ["==", "@"] {
        if let Some((name, version)) = source.split_once(separator) {
            let version = version.trim();
            if !name.is_empty() && !version.is_empty() {
                return (name, Some(version));
            }
        }
    }
    (source, None)
}

/// Warehouse JSON URL for `name`, at `version` when one is pinned.
pub fn pypi_json_url(base: &str, name: &str) -> String {
    format!("{}/pypi/{name}/json", base.trim_end_matches('/'))
}

/// Warehouse JSON URL for one release.
pub fn pypi_release_json_url(base: &str, name: &str, version: &str) -> String {
    format!("{}/pypi/{name}/{version}/json", base.trim_end_matches('/'))
}

/// Write Warehouse JSON (and sdist, when listed) under `ingest_root/pypi/`.
pub fn materialize_pypi(
    name: &str,
    client: &dyn RegistryClient,
    warehouse_base: &str,
    ingest_root: &Path,
) -> Result<MaterializedIngest, RegistryError> {
    let (name, pinned) = split_name_and_version(name);
    let url = match pinned {
        Some(version) => pypi_release_json_url(warehouse_base, name, version),
        None => pypi_json_url(warehouse_base, name),
    };
    let bytes = client.get(&url)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| RegistryError::Parse(format!("warehouse json: {error}")))?;
    let pkg = value
        .pointer("/info/name")
        .and_then(|value| value.as_str())
        .unwrap_or(name);
    let version = value
        .pointer("/info/version")
        .and_then(|value| value.as_str())
        .ok_or_else(|| RegistryError::Parse("warehouse json missing info.version".into()))?;
    let dir = ingest_root.join("pypi");
    std::fs::create_dir_all(&dir).map_err(|error| RegistryError::Io(dir.clone(), error))?;
    let dump = dir.join(format!("{pkg}-{version}.json"));
    std::fs::write(&dump, &bytes).map_err(|error| RegistryError::Io(dump.clone(), error))?;
    let source_tree = materialize_pypi_sdist(&value, client, &dir, pkg, version)?;
    Ok(MaterializedIngest { dump, source_tree })
}

fn materialize_pypi_sdist(
    value: &serde_json::Value,
    client: &dyn RegistryClient,
    dir: &Path,
    pkg: &str,
    version: &str,
) -> Result<Option<PathBuf>, RegistryError> {
    let Some(urls) = value.get("urls").and_then(|value| value.as_array()) else {
        return Ok(None);
    };
    let sdist = urls.iter().find(|url| {
        url.get("packagetype")
            .and_then(|value| value.as_str())
            .is_some_and(|kind| kind.eq_ignore_ascii_case("sdist"))
    });
    let Some(sdist) = sdist.or_else(|| urls.first()) else {
        return Ok(None);
    };
    let Some(url) = sdist.get("url").and_then(|value| value.as_str()) else {
        return Ok(None);
    };
    if url.starts_with("https://example.invalid/") {
        return Ok(None);
    }
    let bytes = match client.get(url) {
        Ok(bytes) => bytes,
        Err(RegistryError::Missing(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let filename = sdist
        .get("filename")
        .and_then(|value| value.as_str())
        .unwrap_or("sdist.tar.gz");
    let archive = dir.join(filename);
    std::fs::write(&archive, &bytes).map_err(|error| RegistryError::Io(archive.clone(), error))?;
    let tree = dir.join(format!("{pkg}-{version}"));
    if unpack_sdist(&bytes, &tree).is_ok() {
        return Ok(Some(tree));
    }
    Ok(None)
}

fn unpack_sdist(bytes: &[u8], dest: &Path) -> Result<(), RegistryError> {
    use flate2::read::GzDecoder;
    use tar::Archive;
    std::fs::create_dir_all(dest).map_err(|error| RegistryError::Io(dest.to_path_buf(), error))?;
    let decoder = GzDecoder::new(std::io::Cursor::new(bytes));
    let mut archive = Archive::new(decoder);
    archive
        .unpack(dest)
        .map_err(|error| RegistryError::Io(dest.to_path_buf(), error))?;
    Ok(())
}

/// Write a CRAN JSON dump under `ingest_root/cran/`.
pub fn materialize_cran(
    name: &str,
    client: &dyn RegistryClient,
    crandb_base: &str,
    ingest_root: &Path,
) -> Result<MaterializedIngest, RegistryError> {
    let url = format!("{}/{name}", crandb_base.trim_end_matches('/'));
    let bytes = client.get(&url)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| RegistryError::Parse(format!("cran json: {error}")))?;
    let pkg = value
        .get("Package")
        .or_else(|| value.get("package"))
        .and_then(|value| value.as_str())
        .unwrap_or(name);
    let version = value
        .get("Version")
        .or_else(|| value.get("version"))
        .and_then(|value| value.as_str())
        .ok_or_else(|| RegistryError::Parse("cran json missing Version".into()))?;
    let dir = ingest_root.join("cran");
    std::fs::create_dir_all(&dir).map_err(|error| RegistryError::Io(dir.clone(), error))?;
    let dump = dir.join(format!("{pkg}-{version}.json"));
    std::fs::write(&dump, &bytes).map_err(|error| RegistryError::Io(dump.clone(), error))?;
    Ok(MaterializedIngest {
        dump,
        source_tree: None,
    })
}

/// Write a crates.io JSON dump under `ingest_root/cargo/`.
pub fn materialize_cargo(
    name: &str,
    client: &dyn RegistryClient,
    crates_base: &str,
    ingest_root: &Path,
) -> Result<MaterializedIngest, RegistryError> {
    let url = format!("{}/api/v1/crates/{name}", crates_base.trim_end_matches('/'));
    let bytes = client.get(&url)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| RegistryError::Parse(format!("crates.io json: {error}")))?;
    let pkg = value
        .pointer("/crate/name")
        .and_then(|value| value.as_str())
        .unwrap_or(name);
    let version = value
        .pointer("/crate/max_stable_version")
        .or_else(|| value.pointer("/crate/max_version"))
        .and_then(|value| value.as_str())
        .ok_or_else(|| RegistryError::Parse("crates.io json missing version".into()))?;
    let dir = ingest_root.join("cargo");
    std::fs::create_dir_all(&dir).map_err(|error| RegistryError::Io(dir.clone(), error))?;
    let dump = dir.join(format!("{pkg}-{version}.json"));
    std::fs::write(&dump, &bytes).map_err(|error| RegistryError::Io(dump.clone(), error))?;
    Ok(MaterializedIngest {
        dump,
        source_tree: None,
    })
}

/// Fetch a registry name into `ingest_root` and return the dump path.
pub fn materialize_registry_name(
    name: &str,
    format: ForeignFormat,
    client: &dyn RegistryClient,
    ingest_root: &Path,
) -> Result<MaterializedIngest, RegistryError> {
    match format {
        ForeignFormat::Pypi => materialize_pypi(name, client, "https://pypi.org", ingest_root),
        ForeignFormat::Cran => {
            materialize_cran(name, client, "https://crandb.r-pkg.org", ingest_root)
        }
        ForeignFormat::Cargo => materialize_cargo(name, client, "https://crates.io", ingest_root),
        other => Err(RegistryError::Parse(format!(
            "name-mode ingest is pypi/cran/cargo, not {}",
            other.as_str()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn materialize_pypi_writes_dump_from_map_client() {
        let mut client = MapClient::default();
        client.pages.insert(
            "https://pypi.org/pypi/demo/json".into(),
            br#"{
              "info": {"name": "demo", "version": "1.0.0", "requires_dist": []},
              "urls": []
            }"#
            .to_vec(),
        );
        let root = tempfile::tempdir().expect("temp");
        let ingest = materialize_pypi("demo", &client, "https://pypi.org", root.path())
            .expect("materialize");
        assert!(ingest.dump.ends_with("pypi/demo-1.0.0.json"));
        assert!(ingest.dump.is_file());
        let replay = std::fs::read_to_string(&ingest.dump).expect("read");
        assert!(replay.contains("\"name\": \"demo\""));
    }

    #[test]
    fn registry_name_is_a_single_missing_component() {
        assert!(is_registry_name(Path::new("eon-akmc")));
        assert!(!is_registry_name(Path::new("fixtures/pypi.json")));
    }

    #[test]
    fn get_sends_a_curl_user_agent_and_follows_redirects() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().expect("accept");
                let mut buf = [0_u8; 4096];
                let mut n = 0;
                while n < buf.len() && !buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf[n..]).expect("read") {
                        0 => break,
                        read => n += read,
                    }
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req.lines().any(|line| {
                        line.split_once(':').is_some_and(|(name, value)| {
                            name.eq_ignore_ascii_case("user-agent")
                                && value.trim() == HTTP_USER_AGENT
                        })
                    }),
                    "{req}"
                );
                let resp = if req
                    .lines()
                    .next()
                    .is_some_and(|line| line.contains(" /src "))
                {
                    format!(
                        "HTTP/1.0 302 Found\r\nLocation: http://127.0.0.1:{port}/final\r\n\
                         Content-Length: 0\r\n\r\n"
                    )
                } else {
                    "HTTP/1.0 200 OK\r\nContent-Length: 11\r\n\r\nmpich-bytes".into()
                };
                sock.write_all(resp.as_bytes()).expect("write");
            }
        });
        let body = UreqClient
            .get(&format!("http://127.0.0.1:{port}/src"))
            .expect("fetch");
        assert_eq!(body, b"mpich-bytes");
        server.join().expect("server");
    }
}
