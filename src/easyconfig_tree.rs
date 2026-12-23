//! Easyconfig trees read in place: a directory, or `easybuild/easyconfigs`
//! at one commit of a git object database.
//!
//! A git tree is listed once with `git ls-tree -r`, which needs only tree
//! objects, so a blobless clone serves it. File content is read on demand,
//! one `git show` per file or one `git cat-file --batch` for many; nothing
//! is written to disk.

use anyhow::{bail, Context, Result};
use std::cell::OnceCell;
use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// The directories a walk over a tree on disk has entered, by canonical path.
///
/// A symlink may point back at an ancestor or alias a directory already
/// read; following each one would read the same files again, without end for
/// a cycle and exponentially for nested aliases. A walk enters each real
/// directory once.
#[derive(Default)]
pub(crate) struct DirVisits {
    seen: HashSet<PathBuf>,
}

impl DirVisits {
    /// Whether `dir` has not been entered yet; records it. A directory that
    /// cannot be resolved is not entered.
    pub(crate) fn first(&mut self, dir: &Path) -> bool {
        std::fs::canonicalize(dir).is_ok_and(|real| self.seen.insert(real))
    }
}

/// On Linux, `DirEntry::file_type` already resolves `DT_UNKNOWN` with lstat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Listed {
    Dir,
    File,
    Symlink,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListAction {
    Descend,
    Record,
    Skip,
}

fn listed_of(kind: std::fs::FileType) -> Listed {
    if kind.is_dir() {
        Listed::Dir
    } else if kind.is_file() {
        Listed::File
    } else if kind.is_symlink() {
        Listed::Symlink
    } else {
        Listed::Unknown
    }
}

fn action_of(listed: Listed, stated: Listed, target_is_dir: bool, inside: bool) -> ListAction {
    let resolved = match listed {
        Listed::Unknown => stated,
        other => other,
    };
    match resolved {
        Listed::Symlink if !inside => ListAction::Skip,
        Listed::Dir => ListAction::Descend,
        Listed::Symlink if target_is_dir => ListAction::Descend,
        Listed::File | Listed::Symlink | Listed::Unknown => ListAction::Record,
    }
}

fn lstat_called(listed: Listed) -> bool {
    listed == Listed::Unknown
}

/// `lstat` does not follow a symbolic link.
fn classify_entry(entry: &std::fs::DirEntry, inside: bool) -> Option<ListAction> {
    let listed = listed_of(entry.file_type().ok()?);
    let stated = if lstat_called(listed) {
        listed_of(std::fs::symlink_metadata(entry.path()).ok()?.file_type())
    } else {
        Listed::Unknown
    };
    let resolved_symlink = matches!(
        (listed, stated),
        (Listed::Symlink, _) | (Listed::Unknown, Listed::Symlink)
    );
    let target_is_dir = if inside && resolved_symlink {
        entry.path().is_dir()
    } else {
        false
    };
    Some(action_of(listed, stated, target_is_dir, inside))
}

/// Where a [`Tree`] reads from.
pub(crate) enum TreeKind {
    /// A directory on disk.
    Dir(PathBuf),
    /// `easybuild/easyconfigs` at `commit` in the object database of `repo`.
    Git {
        repo: PathBuf,
        commit: String,
        /// Path relative to `easybuild/easyconfigs/` to its blob id.
        files: BTreeMap<String, String>,
    },
}

/// A directory, or `easybuild/easyconfigs` at one commit of a git checkout.
/// Paths inside it are `/`-separated and relative to its root.
pub(crate) struct Tree {
    pub(crate) kind: TreeKind,
    by_basename: OnceCell<BTreeMap<String, String>>,
}

impl Tree {
    /// `root`, or `root/easybuild/easyconfigs` when that exists.
    pub(crate) fn dir(root: &Path) -> Self {
        let nested = root.join("easybuild").join("easyconfigs");
        let root = if nested.is_dir() {
            nested
        } else {
            root.to_path_buf()
        };
        Self::at(&root)
    }

    /// Exactly the directory `root`.
    pub(crate) fn at(root: &Path) -> Self {
        Self {
            kind: TreeKind::Dir(root.to_path_buf()),
            by_basename: OnceCell::new(),
        }
    }

    /// `easybuild/easyconfigs` at `pin` in `repo`, or `None` when the
    /// repository has no such commit.
    pub(crate) fn git(repo: &Path, pin: &str) -> Result<Option<Self>> {
        let Some(commit) = git_output(
            repo,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{pin}^{{commit}}"),
            ],
        )?
        else {
            return Ok(None);
        };
        let listing = git_output(
            repo,
            &[
                "ls-tree",
                "-r",
                "-z",
                &commit,
                "--",
                "easybuild/easyconfigs/",
            ],
        )?
        .unwrap_or_default();
        let mut files = BTreeMap::new();
        for entry in listing.split('\0') {
            let Some((meta, path)) = entry.split_once('\t') else {
                continue;
            };
            let mut parts = meta.split(' ');
            let (_mode, kind, id) = (parts.next(), parts.next(), parts.next());
            if kind != Some("blob") {
                continue;
            }
            let (Some(id), Some(rel)) = (id, path.strip_prefix("easybuild/easyconfigs/")) else {
                continue;
            };
            files.insert(rel.to_string(), id.to_string());
        }
        Ok(Some(Self {
            kind: TreeKind::Git {
                repo: repo.to_path_buf(),
                commit,
                files,
            },
            by_basename: OnceCell::new(),
        }))
    }

    /// The full commit a git tree is at.
    pub(crate) fn commit(&self) -> Option<&str> {
        match &self.kind {
            TreeKind::Git { commit, .. } => Some(commit),
            TreeKind::Dir(_) => None,
        }
    }

    /// Whether the file `rel` exists. A directory tree has no file at a path
    /// with a `..`, a root, or a prefix: such a path names a file outside it.
    pub(crate) fn has(&self, rel: &str) -> bool {
        match &self.kind {
            TreeKind::Dir(root) => {
                crate::shard_trees::safe_relative(rel).is_ok_and(|rel| root.join(rel).is_file())
            }
            TreeKind::Git { files, .. } => files.contains_key(rel),
        }
    }

    /// The text of `rel`. A git file loses its trailing whitespace.
    pub(crate) fn read(&self, rel: &str) -> Result<String> {
        match &self.kind {
            TreeKind::Dir(root) => {
                let path = root.join(inside(rel)?);
                std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))
            }
            TreeKind::Git { repo, commit, .. } => {
                let spec = format!("{commit}:easybuild/easyconfigs/{rel}");
                git_output(repo, &["show", "--no-ext-diff", "--no-textconv", &spec])?
                    .ok_or_else(|| anyhow::anyhow!("git show {spec} in {}", repo.display()))
            }
        }
    }

    /// The bytes of each of `rels`, exactly as stored. A git tree reads them
    /// through one `git cat-file --batch`.
    pub(crate) fn read_all(&self, rels: &[String]) -> Result<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();
        match &self.kind {
            TreeKind::Dir(root) => {
                for rel in rels {
                    let path = root.join(inside(rel)?);
                    let bytes =
                        std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
                    out.insert(rel.clone(), bytes);
                }
            }
            TreeKind::Git { repo, files, .. } => {
                let mut ids = Vec::with_capacity(rels.len());
                for rel in rels {
                    let id = files
                        .get(rel)
                        .with_context(|| format!("{rel} is not in {}", self.describe()))?;
                    ids.push(id.clone());
                }
                for (rel, bytes) in rels.iter().zip(cat_file_batch(repo, &ids)?) {
                    out.insert(rel.clone(), bytes);
                }
            }
        }
        Ok(out)
    }

    /// Every file under the directory `dir` (`""` for the whole tree), sorted.
    pub(crate) fn files_under(&self, dir: &str) -> Vec<String> {
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{}/", dir.trim_end_matches('/'))
        };
        match &self.kind {
            TreeKind::Git { files, .. } => files
                .range(prefix.clone()..)
                .take_while(|(rel, _)| rel.starts_with(&prefix))
                .map(|(rel, _)| rel.clone())
                .collect(),
            TreeKind::Dir(root) => {
                let mut out = Vec::new();
                let mut visits = DirVisits::default();
                let start = root.join(&prefix);
                visits.first(&start);
                let mut stack = vec![(start, prefix.clone())];
                while let Some((path, rel)) = stack.pop() {
                    let Ok(read) = std::fs::read_dir(&path) else {
                        continue;
                    };
                    for child in read.flatten() {
                        let child_path = child.path();
                        let inside = crate::workspace_fs::link_stays_in_roots(&child_path);
                        let Some(action) = classify_entry(&child, inside) else {
                            continue;
                        };
                        let name = child.file_name().to_string_lossy().into_owned();
                        let child_rel = format!("{rel}{name}");
                        match action {
                            ListAction::Descend => {
                                if !visits.first(&child_path) {
                                    continue;
                                }
                                stack.push((child_path, format!("{child_rel}/")));
                            }
                            ListAction::Record => out.push(child_rel),
                            ListAction::Skip => {}
                        }
                    }
                }
                out.sort();
                out
            }
        }
    }

    /// How a candidate parsed from `rel` names its file: the path on disk,
    /// or `<repo>@<commit>:easybuild/easyconfigs/<rel>`.
    pub(crate) fn label(&self, rel: &str) -> String {
        match &self.kind {
            TreeKind::Dir(root) => root.join(rel).display().to_string(),
            TreeKind::Git { repo, commit, .. } => {
                format!("{}@{commit}:easybuild/easyconfigs/{rel}", repo.display())
            }
        }
    }

    fn describe(&self) -> String {
        match &self.kind {
            TreeKind::Dir(root) => root.display().to_string(),
            TreeKind::Git { repo, commit, .. } => format!("{} at {commit}", repo.display()),
        }
    }

    /// Where EasyBuild's robot finds `file`: `<letter>/<name>/file`, then
    /// anywhere in the tree.
    pub(crate) fn find_easyconfig(&self, file: &str) -> Option<String> {
        if let Some(name) = crate::arch_support::easyconfig_name(file) {
            let rel = format!("{}/{name}/{file}", letter_dir(&name));
            if self.has(&rel) {
                return Some(rel);
            }
        }
        self.by_basename
            .get_or_init(|| self.index())
            .get(file)
            .cloned()
    }

    fn index(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut add = |rel: String| {
            if !rel.ends_with(".eb") {
                return;
            }
            let base = rel.rsplit('/').next().unwrap_or(&rel).to_string();
            out.entry(base).or_insert(rel);
        };
        match &self.kind {
            TreeKind::Git { files, .. } => files.keys().cloned().for_each(&mut add),
            TreeKind::Dir(root) => {
                let mut visits = DirVisits::default();
                visits.first(root);
                let mut stack = vec![(root.clone(), String::new())];
                while let Some((dir, prefix)) = stack.pop() {
                    let Ok(read) = std::fs::read_dir(&dir) else {
                        continue;
                    };
                    let mut children: Vec<_> = read.flatten().collect();
                    children.sort_by_key(|entry| entry.file_name());
                    for child in children {
                        let name = child.file_name().to_string_lossy().into_owned();
                        if name.starts_with('.')
                            || !crate::workspace_fs::link_stays_in_roots(&child.path())
                        {
                            continue;
                        }
                        let rel = join(&prefix, &name);
                        if child.path().is_dir() {
                            if visits.first(&child.path()) {
                                stack.push((child.path(), rel));
                            }
                        } else {
                            add(rel);
                        }
                    }
                }
            }
        }
        out
    }
}

/// Run git in `repo`; `None` when git exits non-zero. Stdout loses its
/// trailing whitespace.
pub(crate) fn git_output(repo: &Path, args: &[&str]) -> Result<Option<String>> {
    let output = crate::git_cmd::git(Some(repo))
        .args(args)
        .output()
        .with_context(|| format!("run git in {}", repo.display()))?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(Some(
        String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_string(),
    ))
}

/// The content of each blob in `ids`, in order, from one
/// `git cat-file --batch`.
fn cat_file_batch(repo: &Path, ids: &[String]) -> Result<Vec<Vec<u8>>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut child = crate::git_cmd::git(Some(repo))
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("run git cat-file in {}", repo.display()))?;
    let mut stdin = child
        .stdin
        .take()
        .context("git cat-file was spawned without piped stdin")?;
    let request: String = ids.iter().map(|id| format!("{id}\n")).collect();
    let writer = std::thread::spawn(move || stdin.write_all(request.as_bytes()));
    let stdout = child
        .stdout
        .take()
        .context("git cat-file was spawned without piped stdout")?;
    let mut reader = BufReader::new(stdout);
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        let mut header = String::new();
        reader
            .read_line(&mut header)
            .with_context(|| format!("git cat-file {id} in {}", repo.display()))?;
        let fields: Vec<&str> = header.split_whitespace().collect();
        let size = match fields.as_slice() {
            [_, "blob", size] => size
                .parse::<usize>()
                .with_context(|| format!("git cat-file {id}: {header:?}"))?,
            _ => bail!("git cat-file {id} in {}: {}", repo.display(), header.trim()),
        };
        let mut bytes = vec![0; size];
        reader.read_exact(&mut bytes)?;
        let mut newline = [0u8; 1];
        reader.read_exact(&mut newline)?;
        out.push(bytes);
    }
    drop(reader);
    writer
        .join()
        .map_err(|_| anyhow::anyhow!("git cat-file writer panicked"))?
        .with_context(|| format!("write to git cat-file in {}", repo.display()))?;
    let status = child.wait()?;
    if !status.success() {
        let mut stderr = String::new();
        if let Some(mut err) = child.stderr.take() {
            let _ = err.read_to_string(&mut stderr);
        }
        bail!("git cat-file in {}: {}", repo.display(), stderr.trim());
    }
    Ok(out)
}

/// `prefix/name`, or `name` when `prefix` is empty.
pub(crate) fn join(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{}/{name}", prefix.trim_end_matches('/'))
    }
}

/// EasyBuild's `letter_dir_for`: the lowercased first letter, `0` otherwise.
pub(crate) fn letter_dir(name: &str) -> String {
    match name.chars().next() {
        Some(c) if c.is_ascii_alphabetic() => c.to_ascii_lowercase().to_string(),
        _ => "0".to_string(),
    }
}

/// `rel` as a path that stays inside a directory tree: every component a
/// plain name. A recipe chooses the names of its patches and sources, so a
/// `..` or an absolute path there would read a file outside the tree.
fn inside(rel: &str) -> Result<PathBuf> {
    crate::shard_trees::safe_relative(rel)
        .map_err(|_| anyhow::anyhow!("{rel} is not a path inside the easyconfigs tree"))
}

/// One lookup EasyBuild makes for a file.
pub(crate) struct Lookup<'a> {
    pub(crate) location: &'a str,
    pub(crate) beside: bool,
    pub(crate) extension: bool,
}

/// Whether `obtain_file` finds `file`: in the easyconfig's directory `dir`
/// of `tree` when `lookup.beside`, then in each of `roots`, each tried as
/// `<letter>/<location>/`, `<location>/`, and itself, with `extensions/` and
/// `packages/` also tried for an extension's file.
pub(crate) fn found_in(
    file: &str,
    lookup: &Lookup<'_>,
    tree: &Tree,
    dir: &str,
    roots: &[&Tree],
) -> bool {
    locate_in(file, lookup, tree, dir, roots).is_some()
}

/// The first place [`found_in`] finds `file`, in the order `obtain_file`
/// tries them: the tree it is in and the path inside that tree.
pub(crate) fn locate_in<'t>(
    file: &str,
    lookup: &Lookup<'_>,
    tree: &'t Tree,
    dir: &str,
    roots: &[&'t Tree],
) -> Option<(&'t Tree, String)> {
    let mut bases: Vec<(&Tree, &str)> = Vec::new();
    if lookup.beside {
        bases.push((tree, dir));
    }
    bases.extend(roots.iter().map(|tree| (*tree, "")));
    let letter = letter_dir(lookup.location);
    let subdirs: &[&str] = if lookup.extension {
        &["extensions", "packages", ""]
    } else {
        &[""]
    };
    bases.into_iter().find_map(|(tree, base)| {
        let candidates = [
            join(&join(base, &letter), lookup.location),
            join(base, lookup.location),
            base.to_string(),
        ];
        candidates.iter().find_map(|dir| {
            subdirs.iter().find_map(|sub| {
                let rel = join(&join(dir, sub), file);
                tree.has(&rel).then_some((tree, rel))
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.org")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.org")
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    #[test]
    fn a_git_tree_lists_blob_ids_and_reads_exact_bytes_in_one_batch() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        git(repo, &["init", "-q"]);
        let a = repo.join("easybuild/easyconfigs/a/A/A-1.0.eb");
        let p = repo.join("easybuild/easyconfigs/a/A/A-1.0.patch");
        std::fs::create_dir_all(a.parent().unwrap()).unwrap();
        std::fs::write(&a, "name = 'A'\n\n").unwrap();
        std::fs::write(&p, b"\x00binary\n").unwrap();
        std::fs::write(repo.join("README"), "outside\n").unwrap();
        git(repo, &["add", "-A"]);
        git(repo, &["commit", "-q", "-m", "one"]);

        let tree = Tree::git(repo, "HEAD").unwrap().expect("HEAD exists");
        assert_eq!(tree.commit().unwrap().len(), 40);
        assert_eq!(tree.files_under(""), ["a/A/A-1.0.eb", "a/A/A-1.0.patch"]);
        assert_eq!(tree.files_under("a/A"), tree.files_under(""));
        assert!(tree.files_under("a/AB").is_empty());
        assert_eq!(
            tree.find_easyconfig("A-1.0.eb").as_deref(),
            Some("a/A/A-1.0.eb")
        );
        let read = tree.read_all(&tree.files_under("")).unwrap();
        assert_eq!(read["a/A/A-1.0.eb"], b"name = 'A'\n\n");
        assert_eq!(read["a/A/A-1.0.patch"], b"\x00binary\n");
        assert!(tree
            .label("a/A/A-1.0.eb")
            .ends_with(":easybuild/easyconfigs/a/A/A-1.0.eb"));
        assert!(Tree::git(repo, "0000000").unwrap().is_none());
    }

    #[test]
    fn a_directory_tree_lists_and_reads_the_same_way() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("easybuild/easyconfigs");
        std::fs::create_dir_all(root.join("a/A")).unwrap();
        std::fs::write(root.join("a/A/A-1.0.eb"), "x").unwrap();
        let tree = Tree::dir(tmp.path());
        assert_eq!(tree.files_under(""), ["a/A/A-1.0.eb"]);
        assert_eq!(
            tree.read_all(&["a/A/A-1.0.eb".into()]).unwrap()["a/A/A-1.0.eb"],
            b"x"
        );
        assert!(tree.commit().is_none());
    }

    #[test]
    fn a_directory_tree_has_and_reads_nothing_outside_itself() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("tree");
        std::fs::create_dir_all(root.join("a/A/nested")).unwrap();
        std::fs::write(root.join("a/A/nested/in.patch"), "in").unwrap();
        std::fs::write(tmp.path().join("secret"), "out").unwrap();
        let tree = Tree::at(&root);
        let absolute = tmp.path().join("secret").display().to_string();
        for rel in ["../secret", "a/A/../../../secret", absolute.as_str(), ""] {
            assert!(!tree.has(rel), "{rel}");
            assert!(tree.read(rel).is_err(), "{rel}");
            let error = tree.read_all(&[rel.to_string()]).unwrap_err().to_string();
            assert!(
                error.contains("not a path inside the easyconfigs tree"),
                "{error}"
            );
        }
        assert!(tree.has("a/A/nested/in.patch"));
        assert_eq!(tree.read("a/A/nested/in.patch").unwrap(), "in");
        assert_eq!(
            tree.read_all(&["a/A/nested/in.patch".into()]).unwrap()["a/A/nested/in.patch"],
            b"in"
        );
        let found = locate_in(
            "../../../secret",
            &Lookup {
                location: "A",
                beside: true,
                extension: false,
            },
            &tree,
            "a/A",
            &[&tree],
        );
        assert!(found.is_none());
    }

    #[test]
    fn an_unknown_listing_uses_lstat_and_a_known_type_does_not() {
        assert!(lstat_called(Listed::Unknown));
        assert!(!lstat_called(Listed::Dir));
        assert!(!lstat_called(Listed::File));
        assert!(!lstat_called(Listed::Symlink));
        assert_eq!(
            action_of(Listed::Unknown, Listed::Dir, false, true),
            ListAction::Descend
        );
        assert_eq!(
            action_of(Listed::Unknown, Listed::Dir, true, false),
            ListAction::Descend
        );
        assert_eq!(
            action_of(Listed::Unknown, Listed::File, false, true),
            ListAction::Record
        );
        assert_eq!(
            action_of(Listed::Unknown, Listed::Symlink, true, true),
            ListAction::Descend
        );
        assert_eq!(
            action_of(Listed::Unknown, Listed::Symlink, false, true),
            ListAction::Record
        );
        assert_eq!(
            action_of(Listed::Unknown, Listed::Symlink, true, false),
            ListAction::Skip
        );
        assert_eq!(
            action_of(Listed::Unknown, Listed::Unknown, false, true),
            ListAction::Record
        );
        assert_eq!(
            action_of(Listed::Dir, Listed::Symlink, false, false),
            ListAction::Descend
        );
        assert_eq!(
            action_of(Listed::File, Listed::Dir, true, true),
            ListAction::Record
        );
        assert_eq!(
            action_of(Listed::Symlink, Listed::Dir, true, true),
            ListAction::Descend
        );
        assert_eq!(
            action_of(Listed::Symlink, Listed::File, true, false),
            ListAction::Skip
        );
        assert_eq!(
            action_of(Listed::Symlink, Listed::Unknown, false, true),
            ListAction::Record
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_listing_action_matches_the_directory_entry() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("dir")).unwrap();
        std::fs::write(temp.path().join("file.eb"), "x").unwrap();
        std::os::unix::fs::symlink(temp.path().join("dir"), temp.path().join("link")).unwrap();
        std::os::unix::fs::symlink(temp.path().join("file.eb"), temp.path().join("filelink"))
            .unwrap();
        assert!(Command::new("mkfifo")
            .arg(temp.path().join("pipe"))
            .status()
            .unwrap()
            .success());
        let mut saw = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(temp.path()).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            saw.insert(name, classify_entry(&entry, true));
        }
        assert_eq!(saw.get("dir").copied().flatten(), Some(ListAction::Descend));
        assert_eq!(
            saw.get("file.eb").copied().flatten(),
            Some(ListAction::Record)
        );
        assert_eq!(
            saw.get("link").copied().flatten(),
            Some(ListAction::Descend)
        );
        assert_eq!(
            saw.get("filelink").copied().flatten(),
            Some(ListAction::Record)
        );
        assert_eq!(saw.get("pipe").copied().flatten(), Some(ListAction::Record));
        let link = std::fs::read_dir(temp.path())
            .unwrap()
            .flatten()
            .find(|entry| entry.file_name() == "link")
            .unwrap();
        assert_eq!(classify_entry(&link, false), Some(ListAction::Skip));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_directory_inside_the_roots_is_walked() {
        let temp = tempfile::tempdir().unwrap();
        let tree = temp.path().join("tree");
        let other = temp.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("A-1.0.eb"), "name = 'A'\n").unwrap();
        std::fs::create_dir(&tree).unwrap();
        std::os::unix::fs::symlink(&other, tree.join("alias")).unwrap();
        let root = temp.path().to_path_buf();
        let _guard = crate::workspace_fs::TreeLinkGuard::enter(&[root]);
        assert_eq!(Tree::at(&tree).files_under(""), ["alias/A-1.0.eb"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_directory_outside_the_roots_is_skipped() {
        let temp = tempfile::tempdir().unwrap();
        let tree = temp.path().join("tree");
        let other = temp.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("A-1.0.eb"), "x").unwrap();
        std::fs::create_dir(&tree).unwrap();
        std::fs::write(tree.join("B-1.0.eb"), "y").unwrap();
        std::os::unix::fs::symlink(&other, tree.join("alias")).unwrap();
        let guard = crate::workspace_fs::TreeLinkGuard::enter(std::slice::from_ref(&tree));
        assert_eq!(Tree::at(&tree).files_under(""), ["B-1.0.eb"]);
        assert!(!guard.refused().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn without_a_root_guard_a_symlink_directory_is_walked() {
        let temp = tempfile::tempdir().unwrap();
        let tree = temp.path().join("tree");
        let other = temp.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("A-1.0.eb"), "x").unwrap();
        std::fs::create_dir(&tree).unwrap();
        std::os::unix::fs::symlink(&other, tree.join("alias")).unwrap();
        assert_eq!(Tree::at(&tree).files_under(""), ["alias/A-1.0.eb"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_file_is_recorded_and_a_cycle_is_listed_once() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("A-1.0.eb"), "x").unwrap();
        std::fs::write(root.join("sub/B-1.0.eb"), "y").unwrap();
        std::os::unix::fs::symlink(root.join("A-1.0.eb"), root.join("L-1.0.eb")).unwrap();
        std::os::unix::fs::symlink(root, root.join("sub/up")).unwrap();
        assert!(Command::new("mkfifo")
            .arg(root.join("pipe"))
            .status()
            .unwrap()
            .success());
        assert_eq!(
            Tree::at(root).files_under(""),
            ["A-1.0.eb", "L-1.0.eb", "pipe", "sub/B-1.0.eb"]
        );
    }
}
