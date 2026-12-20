//! Declarative transport, executor, runtime, and EasyBuild workload routing.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;
use thiserror::Error;

/// Schema version of a target configuration layer.
pub const TARGET_CONFIG_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// One TOML layer of build-target configuration.
pub struct TargetConfigLayer {
    /// Must equal [`TARGET_CONFIG_SCHEMA_VERSION`].
    pub schema_version: u32,
    #[serde(default)]
    /// Target definitions, merged by name across layers.
    pub targets: Vec<TargetPatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// A target definition, or an override of one from an earlier layer.
///
/// Each layer is optional so a site can override just the piece it cares
/// about, e.g. only the scheduler account.
pub struct TargetPatch {
    /// Target name, the key layers merge on.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// How commands reach the machine.
    pub transport: Option<TargetTransport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// How work is scheduled once there.
    pub executor: Option<TargetExecutor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// What the build runs inside.
    pub runtime: Option<TargetRuntime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// How EasyBuild itself is invoked.
    pub easybuild: Option<EasyBuildWorkload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
/// How a command gets to the target machine.
pub enum TargetTransport {
    /// Run on this machine.
    Local,
    /// Run over SSH.
    Ssh {
        /// Host to connect to, as ssh understands it.
        host: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// Port, when it is not the default.
        port: Option<u16>,
        #[serde(default = "default_ssh_command")]
        /// SSH client program.
        command: String,
        #[serde(default = "default_rsync_command")]
        /// Program used to copy the bundle across.
        sync_command: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
/// How work is scheduled on the target.
pub enum TargetExecutor {
    /// Run immediately, in the foreground.
    Direct,
    /// Submit through Slurm and wait.
    Slurm {
        #[serde(default = "default_srun_command")]
        /// Submission program.
        command: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// Partition to submit to.
        partition: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// Account to charge.
        account: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// CPUs to request.
        cpus: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// Memory to request, in the scheduler's own units.
        memory: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// Wall-clock limit, in the scheduler's own format.
        time: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// Generic resources, e.g. GPUs.
        gres: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
/// What the build runs inside.
///
/// A container limits ABI contamination. It is not by itself a security
/// boundary, so mount only what the build needs.
pub enum TargetRuntime {
    /// Directly on the host.
    Host,
    /// Inside a Podman container.
    Podman {
        /// Image to run.
        image: String,
        #[serde(default = "default_podman_command")]
        /// Container program.
        command: String,
        #[serde(default)]
        /// Extra arguments passed to it.
        args: Vec<String>,
        #[serde(default)]
        /// Mounts, in the runtime's own syntax.
        mounts: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// Working directory inside the container.
        workdir: Option<String>,
    },
    /// Inside a Docker container.
    Docker {
        /// Image to run.
        image: String,
        #[serde(default = "default_docker_command")]
        /// Container program.
        command: String,
        #[serde(default)]
        /// Extra arguments passed to it.
        args: Vec<String>,
        #[serde(default)]
        /// Mounts, in the runtime's own syntax.
        mounts: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// Working directory inside the container.
        workdir: Option<String>,
    },
    /// EESSI apptainer via `eessi_container.sh` (CVMFS fuse in the image).
    ///
    /// Plan on the host; this runtime is the install backend. The host
    /// EasyBuild binary need not run inside the Debian 12 image.
    Eessi {
        #[serde(default = "default_eessi_command")]
        /// Path to `eessi_container.sh`.
        command: String,
        /// Host directory used as `--storage` (image cache and tmp).
        storage: String,
        #[serde(default = "default_eessi_access")]
        /// `ro` or `rw` CVMFS access.
        access: String,
        #[serde(default)]
        /// Extra binds in `src:dest:mode` form, joined as `--extra-bind-paths`.
        extra_bind_paths: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        /// Resume an existing `--storage` session directory.
        resume: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// How EasyBuild is invoked on the target.
pub struct EasyBuildWorkload {
    /// The eb program.
    pub command: String,
    #[serde(default)]
    /// Robot search paths, in order.
    pub robot_paths: Vec<String>,
    /// Where builds are staged.
    pub work_root: String,
    /// Temporary space. Point this at disk, not a small tmpfs.
    pub tmp_root: String,
    #[serde(default)]
    /// Environment variables set for the build.
    pub environment: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// A fully resolved target: every layer decided.
pub struct BuildTarget {
    /// Target name.
    pub name: String,
    /// How commands reach it.
    pub transport: TargetTransport,
    /// How work is scheduled.
    pub executor: TargetExecutor,
    /// What the build runs inside.
    pub runtime: TargetRuntime,
    /// How EasyBuild is invoked.
    pub easybuild: EasyBuildWorkload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// A command as it will be run, after every layer has wrapped it.
///
/// Kept as program and arguments rather than a string so it can be executed
/// without a shell, and quoted back to a reader exactly as it ran.
pub struct CommandPlan {
    /// Program to execute.
    pub program: String,
    /// Arguments, already ordered.
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// One probe of a target layer and what it returned.
pub struct DoctorCheck {
    /// Layer probed: transport, executor, runtime, or easybuild.
    pub layer: String,
    /// The command run, so it can be repeated by hand.
    pub command: CommandPlan,
    /// Whether the probe passed.
    pub success: bool,
    /// Exit status, when the process produced one.
    pub exit_code: Option<i32>,
    /// Captured standard output.
    pub stdout: String,
    /// Captured standard error.
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Why a probe that exited 0 still failed.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// The result of probing every layer of a target.
pub struct TargetDoctorReport {
    /// Target probed.
    pub target: String,
    /// One check per layer, in the order they were run.
    pub checks: Vec<DoctorCheck>,
}

impl TargetDoctorReport {
    /// Whether every check passed.
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|check| check.success)
    }
}

impl TargetConfigLayer {
    /// Parse a target layer from TOML text.
    pub fn from_toml_str(input: &str) -> Result<Self, TargetError> {
        let layer: Self = toml::from_str(input)?;
        layer.validate()?;
        Ok(layer)
    }

    /// Parse a target layer from a file.
    pub fn from_path(path: &Path) -> Result<Self, TargetError> {
        let input = std::fs::read_to_string(path)
            .map_err(|error| TargetError::Io(path.display().to_string(), error))?;
        Self::from_toml_str(&input)
    }

    fn validate(&self) -> Result<(), TargetError> {
        if self.schema_version != TARGET_CONFIG_SCHEMA_VERSION {
            return Err(TargetError::UnsupportedSchema(self.schema_version));
        }
        if self
            .targets
            .iter()
            .any(|target| target.name.trim().is_empty())
        {
            return Err(TargetError::EmptyName);
        }
        Ok(())
    }
}

/// Merge layers by target name and return the fully resolved targets.
///
/// A later layer overrides an earlier one field by field, so a site layer can
/// change the scheduler account without restating the transport.
pub fn resolve_target_layers(
    layers: &[TargetConfigLayer],
) -> Result<Vec<BuildTarget>, TargetError> {
    let mut order = Vec::new();
    let mut targets: HashMap<String, TargetPatch> = HashMap::new();
    for layer in layers {
        layer.validate()?;
        for patch in &layer.targets {
            if !targets.contains_key(&patch.name) {
                order.push(patch.name.clone());
                targets.insert(
                    patch.name.clone(),
                    TargetPatch {
                        name: patch.name.clone(),
                        transport: None,
                        executor: None,
                        runtime: None,
                        easybuild: None,
                    },
                );
            }
            let Some(target) = targets.get_mut(&patch.name) else {
                return Err(TargetError::MissingLayer(patch.name.clone(), "target"));
            };
            if patch.transport.is_some() {
                target.transport = patch.transport.clone();
            }
            if patch.executor.is_some() {
                target.executor = patch.executor.clone();
            }
            if patch.runtime.is_some() {
                target.runtime = patch.runtime.clone();
            }
            if patch.easybuild.is_some() {
                target.easybuild = patch.easybuild.clone();
            }
        }
    }

    order
        .into_iter()
        .map(|name| {
            let target = targets
                .remove(&name)
                .ok_or_else(|| TargetError::MissingLayer(name.clone(), "target"))?;
            let built = BuildTarget {
                name: name.clone(),
                transport: target
                    .transport
                    .ok_or_else(|| TargetError::MissingLayer(name.clone(), "transport"))?,
                executor: target
                    .executor
                    .ok_or_else(|| TargetError::MissingLayer(name.clone(), "executor"))?,
                runtime: target
                    .runtime
                    .ok_or_else(|| TargetError::MissingLayer(name.clone(), "runtime"))?,
                easybuild: target
                    .easybuild
                    .ok_or(TargetError::MissingLayer(name, "easybuild"))?,
            };
            validate_resolved_target(&built)?;
            Ok(built)
        })
        .collect()
}

/// True when ssh or rsync would read `host` as an option, not a destination.
///
/// The host is one argument of the ssh command line and the start of the
/// rsync destination, so a value such as `-oProxyCommand=...` is an option
/// that runs a command on the controlling machine. The user and the host of
/// a `user@host` value are both checked, and so is a value with whitespace
/// before the `-`.
fn ssh_host_reads_as_option(host: &str) -> bool {
    let host = host.trim_start();
    host.starts_with('-')
        || host
            .rsplit_once('@')
            .is_some_and(|(_, name)| name.trim_start().starts_with('-'))
}

/// A layer may name a field and leave it blank; the resolved target may not.
fn validate_resolved_target(target: &BuildTarget) -> Result<(), TargetError> {
    if let TargetTransport::Ssh {
        host,
        command,
        sync_command,
        ..
    } = &target.transport
    {
        for (value, what) in [
            (host, "ssh host"),
            (command, "ssh command"),
            (sync_command, "sync_command"),
        ] {
            if value.trim().is_empty() {
                return Err(TargetError::EmptyField(target.name.clone(), what));
            }
        }
        if ssh_host_reads_as_option(host) {
            return Err(TargetError::OptionLikeField(
                target.name.clone(),
                "ssh host",
                host.clone(),
            ));
        }
    }
    for (value, what) in [
        (&target.easybuild.command, "easybuild command"),
        (&target.easybuild.work_root, "work_root"),
        (&target.easybuild.tmp_root, "tmp_root"),
    ] {
        if value.trim().is_empty() {
            return Err(TargetError::EmptyField(target.name.clone(), what));
        }
    }
    match &target.runtime {
        TargetRuntime::Podman { image, command, .. }
        | TargetRuntime::Docker { image, command, .. } => {
            if image.trim().is_empty() {
                return Err(TargetError::EmptyField(
                    target.name.clone(),
                    "runtime image",
                ));
            }
            if command.trim().is_empty() {
                return Err(TargetError::EmptyField(
                    target.name.clone(),
                    "runtime command",
                ));
            }
        }
        TargetRuntime::Eessi {
            storage, command, ..
        } => {
            if storage.trim().is_empty() {
                return Err(TargetError::EmptyField(
                    target.name.clone(),
                    "eessi storage",
                ));
            }
            if command.trim().is_empty() {
                return Err(TargetError::EmptyField(
                    target.name.clone(),
                    "eessi command",
                ));
            }
        }
        TargetRuntime::Host => {}
    }
    Ok(())
}

impl BuildTarget {
    /// Where the bundle will live on the target.
    pub fn staged_bundle_path(&self, local_bundle: &Path) -> String {
        match &self.transport {
            TargetTransport::Local => local_bundle.display().to_string(),
            TargetTransport::Ssh { .. } => {
                let name = local_bundle
                    .file_name()
                    .and_then(|value| value.to_str())
                    .filter(|value| !value.is_empty())
                    .unwrap_or("bundle");
                format!("{}/bundles/{name}", self.easybuild.work_root)
            }
        }
    }

    /// Copy the bundle to the target and return its path there.
    pub fn stage_bundle(&self, local_bundle: &Path) -> Result<String, TargetError> {
        let destination = self.staged_bundle_path(local_bundle);
        let TargetTransport::Ssh {
            host,
            port,
            command,
            sync_command,
        } = &self.transport
        else {
            return Ok(destination);
        };

        let mkdir = self.route_tokens(
            vec!["mkdir".into(), "-p".into(), destination.clone()],
            false,
        );
        let mkdir_output = mkdir.execute()?;
        if !mkdir_output.status.success() {
            return Err(TargetError::CommandFailed {
                program: mkdir.program,
                exit_code: mkdir_output.status.code(),
                stderr: String::from_utf8_lossy(&mkdir_output.stderr).into_owned(),
            });
        }

        let mut sync = Command::new(sync_command);
        sync.arg("-az");
        let remote_shell = match port {
            Some(port) => format!("{command} -p {port}"),
            None => command.clone(),
        };
        sync.arg("--rsh").arg(remote_shell);
        sync.arg(format!("{}/", local_bundle.display()));
        sync.arg(format!("{host}:{destination}/"));
        let output = sync
            .output()
            .map_err(|error| TargetError::Spawn(sync_command.clone(), error))?;
        if !output.status.success() {
            return Err(TargetError::CommandFailed {
                program: sync_command.clone(),
                exit_code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            });
        }
        Ok(destination)
    }

    /// Read a path on the target through the transport, not the controller.
    ///
    /// EasyBuild writes command logs under `EASYBUILD_TMPDIR` on the target.
    /// A controller-local open misses those files and classification then
    /// sees only the outer `ERROR` line.
    pub fn read_file(&self, path: &Path) -> Result<String, TargetError> {
        let plan = self.route_tokens(vec!["cat".into(), path.display().to_string()], false);
        let output = plan.execute()?;
        if !output.status.success() {
            return Err(TargetError::CommandFailed {
                program: plan.program,
                exit_code: output.status.code(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// The command that builds one recipe, wrapped by every layer.
    pub fn build_command(&self, recipe: &str) -> CommandPlan {
        self.build_command_with_robot_paths(recipe, &[])
    }

    /// Route an EasyBuild command with additional robot roots after configured roots.
    pub fn build_command_with_robot_paths(
        &self,
        recipe: &str,
        additional_robot_paths: &[String],
    ) -> CommandPlan {
        self.build_command_with_overlay(recipe, additional_robot_paths, &[])
    }

    /// Route an EasyBuild command with extra robot roots and easyblock modules.
    ///
    /// Easyblocks go to `--include-easyblocks` as explicit files, comma
    /// separated, so the command does not depend on a shell or on EasyBuild
    /// expanding a pattern.
    pub fn build_command_with_overlay(
        &self,
        recipe: &str,
        additional_robot_paths: &[String],
        easyblocks: &[String],
    ) -> CommandPlan {
        let scrub_wrappers = self.should_scrub_compiler_wrappers();
        let mut tokens = self.easybuild_workload_prefix(scrub_wrappers);
        tokens.push(self.easybuild.command.clone());
        let mut robot_paths = self.easybuild.robot_paths.clone();
        for path in additional_robot_paths {
            if !robot_paths.contains(path) {
                robot_paths.push(path.clone());
            }
        }
        if !robot_paths.is_empty() {
            tokens.push(format!("--robot={}", robot_paths.join(":")));
        }
        if !easyblocks.is_empty() {
            tokens.push(format!("--include-easyblocks={}", easyblocks.join(",")));
        }
        tokens.push(format!("--buildpath={}/build", self.easybuild.work_root));
        if let Some(installpath) = self.easybuild.environment.get("EASYBUILD_INSTALLPATH") {
            // Keep installpath explicit on the eb invocation so verification
            // runs cannot silently reuse an old prefix from ambient defaults.
            tokens.push(format!("--installpath={installpath}"));
        }
        tokens.push(recipe.to_string());
        self.route_tokens(self.runtime_tokens(tokens), true)
    }

    /// The command that runs a verification program on the target.
    ///
    /// True when commands execute directly on the local host without SSH,
    /// Slurm, or container indirection.
    pub fn is_local_direct_host(&self) -> bool {
        matches!(
            (&self.transport, &self.executor, &self.runtime),
            (
                TargetTransport::Local,
                TargetExecutor::Direct,
                TargetRuntime::Host
            )
        )
    }

    /// Uses the same workload prefix as a build: `EASYBUILD_TMPDIR` and the
    /// target environment. Wrapper variables are scrubbed only when `program`
    /// is EasyBuild itself. With `EASYBUILD_INSTALLPATH` set, the module tree
    /// under it goes first on `MODULEPATH` and on `EESSI_EXTRA_MODULEPATH`,
    /// so `module load` finds what the build installed there.
    pub fn verification_command(&self, program: &str, args: &[String]) -> CommandPlan {
        let scrub_wrappers =
            self.should_scrub_compiler_wrappers() && self.is_easybuild_program(program);
        let mut tokens = self.easybuild_workload_prefix(scrub_wrappers);
        if let Some(tree) = self.installed_module_tree() {
            if self.is_local_direct_host() {
                for key in ["MODULEPATH", "EESSI_EXTRA_MODULEPATH"] {
                    let current = self
                        .easybuild
                        .environment
                        .get(key)
                        .cloned()
                        .or_else(|| std::env::var(key).ok())
                        .filter(|v| !v.is_empty());
                    let value = match current {
                        Some(existing) => format!("{tree}:{existing}"),
                        None => tree.clone(),
                    };
                    tokens.push(format!("{key}={value}"));
                }
            } else {
                tokens.extend([
                    "sh".into(),
                    "-c".into(),
                    PREPEND_MODULE_TREE.into(),
                    "sh".into(),
                    tree,
                ]);
            }
        }
        tokens.push(program.to_string());
        tokens.extend(args.iter().cloned());
        self.route_tokens(self.runtime_tokens(tokens), true)
    }

    /// Where EasyBuild writes module files for `EASYBUILD_INSTALLPATH`.
    ///
    /// `EASYBUILD_INSTALLPATH_MODULES` replaces `<installpath>/<subdir>`, as
    /// in EasyBuild's own `install_path('mod')`.
    fn installed_module_tree(&self) -> Option<String> {
        let environment = &self.easybuild.environment;
        let installpath = environment.get("EASYBUILD_INSTALLPATH")?;
        let base = match environment.get("EASYBUILD_INSTALLPATH_MODULES") {
            Some(modules) => modules.clone(),
            None => {
                let subdir = environment
                    .get("EASYBUILD_SUBDIR_MODULES")
                    .map_or("modules", String::as_str);
                format!("{installpath}/{subdir}")
            }
        };
        let suffix = environment
            .get("EASYBUILD_SUFFIX_MODULES_PATH")
            .map_or("all", String::as_str);
        Some(format!("{base}/{suffix}"))
    }

    /// `env` prefix shared by builds, verification, and the doctor EasyBuild probe.
    fn easybuild_workload_prefix(&self, scrub_wrappers: bool) -> Vec<String> {
        let mut tokens = vec!["env".to_string()];
        if scrub_wrappers {
            for name in self.compiler_wrapper_env_unsets() {
                tokens.push("-u".into());
                tokens.push(name);
            }
        }
        tokens.push(format!("EASYBUILD_TMPDIR={}", self.easybuild.tmp_root));
        tokens.extend(self.easybuild_env_assignments(scrub_wrappers));
        tokens
    }

    /// Check that EASYBUILD_TMPDIR exists, is writable, and has free space/inodes.
    ///
    /// EasyBuild shells out to compilers and wrappers very early; a broken tmp
    /// directory then surfaces as opaque configure/compiler failures.
    pub fn easybuild_tmpdir_preflight_command(&self) -> CommandPlan {
        let script = r#"set -eu
tmp="${EB_STACK_TMPDIR:?}"
if [ ! -d "$tmp" ]; then
  echo "EASYBUILD_TMPDIR '$tmp' does not exist" >&2
  exit 40
fi
if [ ! -w "$tmp" ]; then
  echo "EASYBUILD_TMPDIR '$tmp' is not writable" >&2
  exit 41
fi
kb_free="$(df -Pk "$tmp" | awk 'NR==2 {print $4}')"
inode_total="$(df -Pi "$tmp" | awk 'NR==2 {print $2}')"
inode_free="$(df -Pi "$tmp" | awk 'NR==2 {print $4}')"
if [ -z "$kb_free" ] || [ "$kb_free" -le 0 ]; then
  echo "EASYBUILD_TMPDIR '$tmp' has no free space (1K blocks: ${kb_free:-unknown})" >&2
  exit 42
fi
# btrfs and ZFS have no inode table and report 0 total and 0 free.
if [ "${inode_total:-0}" != 0 ] && { [ -z "$inode_free" ] || [ "$inode_free" -le 0 ]; }; then
  echo "EASYBUILD_TMPDIR '$tmp' has no free inodes (${inode_free:-unknown})" >&2
  exit 43
fi
"#;
        self.route_tokens(
            self.runtime_tokens(vec![
                "env".into(),
                format!("EB_STACK_TMPDIR={}", self.easybuild.tmp_root),
                "sh".into(),
                "-c".into(),
                script.into(),
            ]),
            true,
        )
    }

    /// Execute the `EASYBUILD_TMPDIR` preflight check: directly via POSIX
    /// `metadata` + `access(2)` + `statvfs(2)` on local host targets without
    /// spawning `sh`/`df`/`awk`, falling back to the remote shell probe on
    /// SSH/Slurm/container targets.
    pub fn run_easybuild_tmpdir_preflight(&self) -> Result<std::process::Output, TargetError> {
        #[cfg(unix)]
        if self.is_local_direct_host() {
            return Ok(local_tmpdir_preflight(&self.easybuild.tmp_root));
        }
        self.easybuild_tmpdir_preflight_command().execute()
    }

    /// Probe the runtime architecture and CPU model on the target.
    pub fn execution_fingerprint_command(&self) -> CommandPlan {
        let script = r#"set -eu
arch="$(uname -m 2>/dev/null || echo unknown)"
cpu_model="$(awk -F: '/^model name[[:space:]]*:/ {sub(/^[[:space:]]+/, "", $2); print $2; exit}' /proc/cpuinfo 2>/dev/null || true)"
if [ -z "$cpu_model" ]; then
  cpu_model="$(uname -p 2>/dev/null || echo unknown)"
fi
printf 'arch=%s\ncpu_model=%s\n' "$arch" "$cpu_model"
"#;
        self.route_tokens(
            self.runtime_tokens(vec!["sh".into(), "-c".into(), script.into()]),
            true,
        )
    }

    /// Probe the runtime architecture and CPU model: directly via `uname(2)`
    /// and `/proc/cpuinfo` on local host targets without spawning `sh`/`awk`,
    /// falling back to the remote shell probe on SSH/Slurm/container targets.
    pub fn probe_execution_fingerprint(&self) -> Option<(String, String)> {
        #[cfg(unix)]
        if self.is_local_direct_host() {
            return Some(local_execution_fingerprint());
        }
        let output = self.execution_fingerprint_command().execute().ok()?;
        if !output.status.success() {
            return None;
        }
        let mut arch = String::new();
        let mut cpu_model = String::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if let Some((name, value)) = line.split_once('=') {
                let value = value.trim();
                if value.is_empty() {
                    continue;
                }
                match name {
                    "arch" => arch = value.to_string(),
                    "cpu_model" => cpu_model = value.to_string(),
                    _ => {}
                }
            }
        }
        Some((arch, cpu_model))
    }

    fn easybuild_env_assignments(&self, scrub_wrappers: bool) -> Vec<String> {
        self.easybuild
            .environment
            .iter()
            .filter(|(name, _)| !(scrub_wrappers && is_compiler_wrapper_env(name)))
            .map(|(name, value)| format!("{name}={value}"))
            .collect()
    }

    fn should_scrub_compiler_wrappers(&self) -> bool {
        !self.easybuild.environment.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("EASYBUILD_USE_CCACHE") && is_truthy(value)
        })
    }

    /// Whether the target sets eb-local's extend mode, read as eb-local
    /// reads it: present, not empty, and not `0`.
    fn engages_eb_local_eessi_extend(&self) -> bool {
        self.easybuild
            .environment
            .get("EB_LOCAL_EESSI_EXTEND")
            .is_some_and(|value| !value.is_empty() && value != "0")
    }

    fn compiler_wrapper_env_unsets(&self) -> Vec<String> {
        let mut names: BTreeSet<String> = BTreeSet::new();
        names.insert("RUSTC_WRAPPER".into());
        names.insert("CMAKE_C_COMPILER_LAUNCHER".into());
        names.insert("CMAKE_CXX_COMPILER_LAUNCHER".into());
        names.insert("CMAKE_CUDA_COMPILER_LAUNCHER".into());
        for (name, _) in std::env::vars() {
            if is_compiler_wrapper_env(&name) {
                names.insert(name);
            }
        }
        for name in self.easybuild.environment.keys() {
            if is_compiler_wrapper_env(name) {
                names.insert(name.clone());
            }
        }
        names.into_iter().collect()
    }

    fn is_easybuild_program(&self, program: &str) -> bool {
        use std::path::Path;
        let program_name = Path::new(program)
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or(program);
        let easybuild_name = Path::new(&self.easybuild.command)
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or(self.easybuild.command.as_str());
        program_name == easybuild_name || program_name == "eb"
    }

    fn runtime_tokens(&self, command: Vec<String>) -> Vec<String> {
        match &self.runtime {
            TargetRuntime::Host => command,
            TargetRuntime::Podman {
                image,
                command: runtime,
                args,
                mounts,
                workdir,
            }
            | TargetRuntime::Docker {
                image,
                command: runtime,
                args,
                mounts,
                workdir,
            } => {
                let mut tokens = vec![runtime.clone(), "run".into(), "--rm".into()];
                tokens.extend(args.iter().cloned());
                for mount in mounts {
                    tokens.push("--volume".into());
                    tokens.push(mount.clone());
                }
                if let Some(workdir) = workdir {
                    tokens.push("--workdir".into());
                    tokens.push(workdir.clone());
                }
                tokens.push(image.clone());
                tokens.extend(command);
                tokens
            }
            TargetRuntime::Eessi {
                command: runtime,
                storage,
                access,
                extra_bind_paths,
                resume,
            } => {
                let mut tokens = vec![
                    runtime.clone(),
                    "--mode".into(),
                    "exec".into(),
                    "--access".into(),
                    access.clone(),
                    "--storage".into(),
                    storage.clone(),
                ];
                if let Some(resume) = resume {
                    tokens.push("--resume".into());
                    tokens.push(resume.clone());
                }
                if !extra_bind_paths.is_empty() {
                    tokens.push("--extra-bind-paths".into());
                    tokens.push(extra_bind_paths.join(","));
                }
                tokens.push("--".into());
                tokens.extend(command);
                tokens
            }
        }
    }

    fn executor_tokens(&self, command: Vec<String>) -> Vec<String> {
        match &self.executor {
            TargetExecutor::Direct => command,
            TargetExecutor::Slurm {
                command: srun,
                partition,
                account,
                cpus,
                memory,
                time,
                gres,
            } => {
                let mut tokens = vec![srun.clone()];
                push_option(&mut tokens, "--partition", partition.as_deref());
                push_option(&mut tokens, "--account", account.as_deref());
                if let Some(cpus) = cpus {
                    tokens.push("--cpus-per-task".into());
                    tokens.push(cpus.to_string());
                }
                push_option(&mut tokens, "--mem", memory.as_deref());
                push_option(&mut tokens, "--time", time.as_deref());
                push_option(&mut tokens, "--gres", gres.as_deref());
                tokens.push("--".into());
                tokens.extend(command);
                tokens
            }
        }
    }

    fn route_tokens(&self, command: Vec<String>, use_executor: bool) -> CommandPlan {
        let tokens = if use_executor {
            self.executor_tokens(command)
        } else {
            command
        };
        match &self.transport {
            TargetTransport::Local => CommandPlan::from_tokens(tokens),
            TargetTransport::Ssh {
                host,
                port,
                command,
                ..
            } => {
                let mut args = Vec::new();
                if let Some(port) = port {
                    args.push("-p".into());
                    args.push(port.to_string());
                }
                args.push(host.clone());
                args.push("--".into());
                args.push(shell_join(&tokens));
                CommandPlan {
                    program: command.clone(),
                    args,
                }
            }
        }
    }
}

impl CommandPlan {
    fn from_tokens(mut tokens: Vec<String>) -> Self {
        let program = if tokens.is_empty() {
            "true".into()
        } else {
            tokens.remove(0)
        };
        Self {
            program,
            args: tokens,
        }
    }

    /// Run the command and capture its output.
    ///
    /// Executed without a shell, so nothing in the plan is re-parsed for
    /// metacharacters.
    pub fn execute(&self) -> Result<std::process::Output, TargetError> {
        Command::new(&self.program)
            .args(&self.args)
            .output()
            .map_err(|error| TargetError::Spawn(self.program.clone(), error))
    }
}

/// Probe every layer of a target and report what answered.
///
/// Run this before a campaign: a target that cannot be reached should fail
/// here rather than halfway through a build.
pub fn doctor_target(target: &BuildTarget) -> Result<TargetDoctorReport, TargetError> {
    let transport = target.route_tokens(vec!["true".into()], false);
    let executor = target.route_tokens(vec!["true".into()], true);
    let runtime_program = match &target.runtime {
        TargetRuntime::Host => vec!["true".into()],
        TargetRuntime::Podman { command, .. } | TargetRuntime::Docker { command, .. } => {
            vec![command.clone(), "--version".into()]
        }
        TargetRuntime::Eessi { command, .. } => vec![command.clone(), "--help".into()],
    };
    let runtime = target.route_tokens(runtime_program, true);
    let mut easybuild_probe =
        target.easybuild_workload_prefix(target.should_scrub_compiler_wrappers());
    easybuild_probe.push(target.easybuild.command.clone());
    easybuild_probe.push("--version".into());
    let easybuild = target.route_tokens(target.runtime_tokens(easybuild_probe), true);
    let eessi_extend = target.engages_eb_local_eessi_extend();
    let checks = [
        ("transport", transport),
        ("executor", executor),
        ("runtime", runtime),
        ("easybuild", easybuild),
    ]
    .into_iter()
    .map(|(layer, command)| {
        let mut check = run_doctor_check(layer, command);
        if eessi_extend && layer == "easybuild" {
            require_easybuild_banner(&mut check);
        }
        check
    })
    .collect();
    Ok(TargetDoctorReport {
        target: target.name.clone(),
        checks,
    })
}

/// First eb-local release in which `EB_LOCAL_EESSI_EXTEND` hands every
/// argument to `eb`.
const EB_LOCAL_EESSI_EXTEND_SINCE: &str = "2.5.0";

/// Under `EB_LOCAL_EESSI_EXTEND`, exit 0 does not show that `eb` ran: an
/// eb-local without that mode answers `--version` itself. Only EasyBuild
/// prints its banner.
fn require_easybuild_banner(check: &mut DoctorCheck) {
    if check.success && !check.stdout.contains("This is EasyBuild ") {
        check.success = false;
        check.reason = Some(format!(
            "EB_LOCAL_EESSI_EXTEND is set, but --version exited 0 without \
             printing \"This is EasyBuild\", so eb never ran. eb-local before \
             {EB_LOCAL_EESSI_EXTEND_SINCE} has no extend mode and answers \
             --version itself."
        ));
    }
}

/// Probe one layer. A command that cannot be started is a failed check, not
/// an abort: the other layers still answer, which is what an operator reads.
fn run_doctor_check(layer: &str, command: CommandPlan) -> DoctorCheck {
    match command.execute() {
        Ok(output) => DoctorCheck {
            layer: layer.into(),
            success: output.status.success(),
            exit_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            reason: None,
            command,
        },
        Err(error) => DoctorCheck {
            layer: layer.into(),
            success: false,
            exit_code: None,
            stdout: String::new(),
            stderr: error.to_string(),
            reason: None,
            command,
        },
    }
}

fn push_option(tokens: &mut Vec<String>, flag: &str, value: Option<&str>) {
    if let Some(value) = value {
        tokens.push(flag.into());
        tokens.push(value.into());
    }
}

fn shell_join(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|token| shell_quote(token))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Quote one argument for a POSIX shell; a plain token is left as it is.
pub fn shell_quote(token: &str) -> String {
    if !token.is_empty()
        && token
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "/_.:=,@%+-".contains(character))
    {
        token.to_string()
    } else {
        format!("'{}'", token.replace('\'', "'\\''"))
    }
}

fn default_ssh_command() -> String {
    "ssh".into()
}

fn default_srun_command() -> String {
    "srun".into()
}

fn default_rsync_command() -> String {
    "rsync".into()
}

fn default_podman_command() -> String {
    "podman".into()
}

fn default_docker_command() -> String {
    "docker".into()
}

fn default_eessi_command() -> String {
    "eessi_container.sh".into()
}

fn default_eessi_access() -> String {
    "ro".into()
}

fn is_truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn is_compiler_wrapper_env(name: &str) -> bool {
    name == "RUSTC_WRAPPER"
        || name.starts_with("SCCACHE_")
        || name.starts_with("CCACHE_")
        || (name.starts_with("CMAKE_") && name.ends_with("_COMPILER_LAUNCHER"))
}

/// Puts `$1` first on `MODULEPATH` and on `EESSI_EXTRA_MODULEPATH`, then
#[cfg(unix)]
fn synthetic_output(code: i32, stderr: String) -> std::process::Output {
    use std::os::unix::process::ExitStatusExt;
    std::process::Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: Vec::new(),
        stderr: stderr.into_bytes(),
    }
}

#[cfg(unix)]
fn local_tmpdir_preflight(tmp: &str) -> std::process::Output {
    let path = Path::new(tmp);
    if !path.is_dir() {
        return synthetic_output(40, format!("EASYBUILD_TMPDIR '{tmp}' does not exist\n"));
    }
    let Ok(cpath) = std::ffi::CString::new(tmp) else {
        return synthetic_output(40, format!("EASYBUILD_TMPDIR '{tmp}' contains NUL byte\n"));
    };
    // SAFETY: cpath is a valid NUL-terminated path string.
    if unsafe { libc::access(cpath.as_ptr(), libc::W_OK) } != 0 {
        return synthetic_output(41, format!("EASYBUILD_TMPDIR '{tmp}' is not writable\n"));
    }
    // Check Linux mount flags and filesystem locality (noexec, read-only, GVFS/CVMFS)
    // directly via statfs(2) without spawning subprocesses.
    if let Ok(prof) = crate::fs_probe::probe_path(path) {
        if let Err((code, msg)) = prof.check_build_tmpdir(path) {
            return synthetic_output(code, format!("{msg}\n"));
        }
    }
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: cpath and stat are valid pointers for statvfs(2).
    if unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) } != 0 {
        return synthetic_output(42, format!("EASYBUILD_TMPDIR '{tmp}' statvfs failed\n"));
    }
    let bytes_free = (stat.f_bavail as u128).saturating_mul(stat.f_frsize as u128);
    let kb_free = bytes_free / 1024;
    if kb_free == 0 {
        return synthetic_output(
            42,
            format!("EASYBUILD_TMPDIR '{tmp}' has no free space (1K blocks: {kb_free})\n"),
        );
    }
    // btrfs and ZFS have no inode table and report 0 total and 0 free.
    if stat.f_files != 0 && stat.f_favail == 0 {
        return synthetic_output(
            43,
            format!(
                "EASYBUILD_TMPDIR '{tmp}' has no free inodes ({})\n",
                stat.f_favail
            ),
        );
    }
    synthetic_output(0, String::new())
}

#[cfg(unix)]
fn local_execution_fingerprint() -> (String, String) {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    let arch = if unsafe { libc::uname(&mut uts) } == 0 {
        // SAFETY: uts.machine is NUL-terminated by the kernel.
        unsafe { std::ffi::CStr::from_ptr(uts.machine.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    } else {
        "unknown".into()
    };
    let cpu_model = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                if key.trim() == "model name" {
                    let trimmed = value.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
                None
            })
        })
        .unwrap_or_else(|| "unknown".into());
    (arch, cpu_model)
}

/// execs the remaining arguments.
///
/// It runs on the target, so both values extend the ones there. The EESSI
/// init replaces `MODULEPATH` and keeps `EESSI_EXTRA_MODULEPATH`, after the
/// EESSI module trees.
const PREPEND_MODULE_TREE: &str = r#"tree=$1
shift
MODULEPATH="$tree${MODULEPATH:+:$MODULEPATH}"
EESSI_EXTRA_MODULEPATH="$tree${EESSI_EXTRA_MODULEPATH:+:$EESSI_EXTRA_MODULEPATH}"
export MODULEPATH EESSI_EXTRA_MODULEPATH
exec "$@""#;

#[derive(Debug, Error)]
/// Why a target could not be configured or reached.
pub enum TargetError {
    #[error("unsupported target config schema version {0}")]
    /// The layer declares a schema this build does not read.
    UnsupportedSchema(u32),
    #[error("target config TOML: {0}")]
    /// The layer is not valid TOML.
    Toml(#[from] toml::de::Error),
    #[error("read target config {0}: {1}")]
    /// A target file could not be read.
    Io(String, std::io::Error),
    #[error("target name cannot be empty")]
    /// A target has no name, so no layer could merge onto it.
    EmptyName,
    #[error("target {0} has no {1} layer")]
    /// A target left a layer undefined that has no default.
    MissingLayer(String, &'static str),
    #[error("target {0}: {1} is empty")]
    /// A resolved target names a layer field it leaves blank.
    EmptyField(String, &'static str),
    #[error("target {0}: {1} {2:?} starts with '-' and would be read as an option")]
    /// A resolved target names a host that a command line reads as an option.
    OptionLikeField(String, &'static str, String),
    #[error("spawn target command {0}: {1}")]
    /// The command could not be started.
    Spawn(String, std::io::Error),
    #[error("target command {program} failed with exit {exit_code:?}: {stderr}")]
    /// The command ran and failed.
    CommandFailed {
        /// Program that failed.
        program: String,
        /// Exit status, when there was one.
        exit_code: Option<i32>,
        /// What it printed on standard error.
        stderr: String,
    },
}
