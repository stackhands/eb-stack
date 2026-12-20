//! The one way this crate starts `git` in a repository.
//!
//! A repository's own configuration can name programs that git runs:
//! `core.sshCommand` for an SSH remote, `core.fsmonitor` when the index is
//! refreshed, a hook directory, an `ext::` remote, a credential helper. The
//! repositories these commands open are named by a caller and can be written
//! by someone else, so every invocation overrides those settings on the
//! command line, where they win over the repository file.

use std::path::Path;
use std::process::Command;

/// Settings passed as `-c KEY=VALUE` ahead of the subcommand.
///
/// - `core.sshCommand=ssh`: an SSH remote runs `ssh` from `PATH`.
/// - `core.fsmonitor=false`: no file system monitor hook runs.
/// - `core.hooksPath=/dev/null`: no hook runs, `reference-transaction` on a
///   fetch included.
/// - `protocol.ext.allow=never`: an `ext::` remote, which is a command line,
///   is refused, also when `url.*.insteadOf` rewrites a remote into one.
/// - `core.pager=cat`: no pager program. `pager.<cmd>` still wins over this,
///   so the command also passes `--no-pager` and sets `GIT_PAGER=cat`.
/// - `credential.helper=` and `core.askPass=`: an empty value clears the
///   helper list and the prompt program.
/// - `core.alternateRefsCommand=true`: a fetch does not run a configured
///   command to list the refs of an alternate object store.
/// - `log.showSignature=false`: `git log` does not start the configured
///   signature verifier (`gpg.program`).
const OVERRIDES: &[&str] = &[
    "core.sshCommand=ssh",
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    "protocol.ext.allow=never",
    "core.pager=cat",
    "credential.helper=",
    "core.askPass=",
    "core.alternateRefsCommand=true",
    "log.showSignature=false",
];

/// `git` with the overrides, run in `repo` when one is given. The caller
/// adds the subcommand and its arguments.
///
/// The environment sets `GIT_TERMINAL_PROMPT=0` so a missing credential is an
/// error and not a prompt, drops `GIT_SSH_COMMAND` and `GIT_EXTERNAL_DIFF`,
/// which win over the command line, and sets `GIT_PROXY_COMMAND` to the empty
/// string: git takes the first `core.gitProxy` it reads, which is the
/// repository's, unless that variable is set, and an empty one means no
/// proxy command.
///
/// `uploadpack.packObjectsHook` needs no override: git reads it only from
/// the system and user configuration. Filter and textconv drivers and
/// `diff.external` run for a checkout, an add or a patch, none of which this
/// crate asks for; the `diff` and `show` callers pass `--no-ext-diff` and
/// `--no-textconv` all the same, and the fetch passes `--upload-pack` so a
/// `remote.NAME.uploadpack` in the repository is not the program it starts.
pub(crate) fn git(repo: Option<&Path>) -> Command {
    let mut command = Command::new("git");
    command
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PROXY_COMMAND", "")
        .env("GIT_PAGER", "cat")
        .env_remove("GIT_SSH_COMMAND")
        .env_remove("GIT_EXTERNAL_DIFF");
    for setting in OVERRIDES {
        command.arg("-c").arg(setting);
    }
    // `pager.<cmd>` is consulted before `core.pager`. `--no-pager` wins over both.
    command.arg("--no-pager");
    if let Some(repo) = repo {
        command.arg("-C").arg(repo);
    }
    command
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The environment of a test command: no system or user configuration
    /// of the host, a home directory beside the repository, and an identity
    /// for the commit.
    fn hermetic(command: &mut Command, repo: &Path) {
        command
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", repo.parent().unwrap_or(repo))
            .env_remove("XDG_CONFIG_HOME");
    }

    /// Plain git, the way a shell runs it: the control for each case.
    fn plain(repo: &Path) -> Command {
        let mut command = Command::new("git");
        hermetic(&mut command, repo);
        command
            .arg("-C")
            .arg(repo)
            .env_remove("GIT_SSH_COMMAND")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.org")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.org");
        command
    }

    fn run(mut command: Command, args: &[&str]) {
        let _ = command.args(args).output().expect("spawn git");
    }

    /// A repository with one commit whose configuration names `script` as the
    /// SSH command and the file system monitor, and whose
    /// `reference-transaction` hook is the same script.
    fn hostile_repository(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let repo = root.join("repo");
        std::fs::create_dir(&repo).unwrap();
        let marker = root.join("marker");
        let script = root.join("run.sh");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho ran >> '{}'\nexit 1\n", marker.display()),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        run(plain(&repo), &["init", "-q", "-b", "main"]);
        std::fs::write(repo.join("file"), "one\n").unwrap();
        run(plain(&repo), &["add", "file"]);
        run(plain(&repo), &["commit", "-q", "-m", "one"]);
        let script_text = script.display().to_string();
        run(plain(&repo), &["config", "core.sshCommand", &script_text]);
        run(plain(&repo), &["config", "core.fsmonitor", &script_text]);
        let hook = repo.join(".git/hooks/reference-transaction");
        std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
        std::fs::copy(&script, &hook).unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_file(&marker);
        (repo, marker)
    }

    const CASES: &[&[&str]] = &[
        // The file system monitor runs when the index is refreshed.
        &["status"],
        // The SSH command runs for an SSH remote; nothing listens on port 1.
        &["fetch", "ssh://127.0.0.1:1/none.git"],
        // The hook runs when a ref changes.
        &["update-ref", "refs/heads/other", "HEAD"],
    ];

    #[test]
    fn repository_configuration_does_not_choose_a_program() {
        for case in CASES {
            let root = tempfile::tempdir().unwrap();
            let (repo, marker) = hostile_repository(root.path());
            run(plain(&repo), case);
            assert!(
                marker.exists(),
                "control: plain git {case:?} runs the configured program"
            );
            std::fs::remove_file(&marker).unwrap();
            run(plain(&repo), &["update-ref", "-d", "refs/heads/other"]);
            let _ = std::fs::remove_file(&marker);
            let mut hardened = git(Some(&repo));
            hermetic(&mut hardened, &repo);
            run(hardened, case);
            assert!(
                !marker.exists(),
                "git {case:?} ran a program the repository configuration names"
            );
        }
    }

    /// The overrides win over the user's configuration file as they win
    /// over the repository's: the same three programs, named globally.
    #[test]
    fn user_configuration_does_not_choose_a_program() {
        for case in CASES {
            let root = tempfile::tempdir().unwrap();
            let (repo, marker) = hostile_repository(root.path());
            let script = root.path().join("run.sh").display().to_string();
            for key in ["core.sshCommand", "core.fsmonitor"] {
                run(plain(&repo), &["config", "--unset", key]);
            }
            let hooks = root.path().join("hooks");
            std::fs::rename(repo.join(".git/hooks"), &hooks).unwrap();
            let global = root.path().join("gitconfig");
            std::fs::write(
                &global,
                format!(
                    "[core]\n\tsshCommand = {script}\n\tfsmonitor = {script}\n\thooksPath = {}\n",
                    hooks.display()
                ),
            )
            .unwrap();

            let mut control = plain(&repo);
            control.env("GIT_CONFIG_GLOBAL", &global);
            run(control, case);
            assert!(
                marker.exists(),
                "control: plain git {case:?} runs the program the user configuration names"
            );
            std::fs::remove_file(&marker).unwrap();
            run(plain(&repo), &["update-ref", "-d", "refs/heads/other"]);
            let _ = std::fs::remove_file(&marker);

            let mut hardened = git(Some(&repo));
            hermetic(&mut hardened, &repo);
            hardened.env("GIT_CONFIG_GLOBAL", &global);
            run(hardened, case);
            assert!(
                !marker.exists(),
                "git {case:?} ran a program the user configuration names"
            );
        }
    }

    #[test]
    fn inherited_program_variables_do_not_reach_git() {
        let command = git(None);
        let envs: Vec<_> = command.get_envs().collect();
        for name in ["GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF"] {
            assert!(
                envs.iter()
                    .any(|(key, value)| *key == std::ffi::OsStr::new(name) && value.is_none()),
                "{name} is removed"
            );
        }
        let args: Vec<_> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        for setting in OVERRIDES {
            assert!(args
                .windows(2)
                .any(|pair| pair[0] == "-c" && pair[1] == *setting));
        }
        assert!(
            args.iter().any(|arg| arg == "--no-pager"),
            "pager.<cmd> is not disabled: {args:?}"
        );
        assert!(
            envs.iter().any(|(key, value)| {
                *key == std::ffi::OsStr::new("GIT_PAGER")
                    && value.and_then(|value| value.to_str()) == Some("cat")
            }),
            "GIT_PAGER is not cat"
        );
    }
}
