//! Persisted build-evaluation campaigns with typed failure findings.

use crate::package::ProductProfile;
use crate::target::{
    BuildTarget, CommandPlan, TargetError, TargetExecutor, TargetRuntime, TargetTransport,
};
use crate::{packaging_gate, resolve_easyconfig_file};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Schema version of a campaign state document.
pub const CAMPAIGN_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone)]
/// What to build, where, and where to keep the state.
pub struct CampaignRequest {
    /// Package bundle produced by the planning stage.
    pub bundle: PathBuf,
    /// Where the build runs: local, SSH, scheduler, or container.
    pub target: BuildTarget,
    /// State file. Also the lock: one campaign owns it at a time.
    pub state_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
/// Where a campaign has got to.
pub enum CampaignStatus {
    /// Created, nothing attempted yet.
    Planned,
    /// An attempt is in flight.
    Running,
    /// An attempt failed and left findings to work through.
    Failed,
    /// Every recipe built and its claims were verified.
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
/// What kind of failure a build hit.
///
/// The class drives routing, so it distinguishes causes that need different
/// responses: a transport failure is worth a retry, a checksum failure never
/// is.
pub enum BuildFindingClass {
    /// The target could not be reached or files could not be moved.
    Transport,
    /// The scheduler or container runtime refused the job.
    Executor,
    /// The build process died without a usable diagnostic.
    Runtime,
    /// The attempt was cancelled or the connection dropped.
    Interrupted,
    /// A source artifact could not be fetched.
    Source,
    /// A downloaded artifact did not match its declared hash.
    Checksum,
    /// A patch failed to apply.
    Patch,
    /// A required dependency is absent from the target.
    DependencyMissing,
    /// The configure step failed.
    Configure,
    /// Compilation failed.
    Compile,
    /// Linking failed.
    Link,
    /// The package test suite failed.
    Test,
    /// The install step failed.
    Install,
    /// EasyBuild refused to install software whose licence (an end user
    /// license agreement) the configuration has not accepted. Accepting it is
    /// the site's decision, never a repair.
    License,
    /// EasyBuild's sanity check failed: it built but is not usable.
    Sanity,
    /// The job ran out of memory, disk, or another quota.
    Resource,
    /// The job exceeded its time limit.
    Timeout,
    /// The output did not match any known signature. Left unclassified
    /// rather than guessed at, so it reaches a human.
    Unknown,
}

/// The name the state file uses, so a summary or history line says
/// `dependency-missing` where the JSON does.
impl std::fmt::Display for BuildFindingClass {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = serde_json::to_value(self).map_err(|_| std::fmt::Error)?;
        formatter.write_str(value.as_str().unwrap_or("unknown"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
/// What kind of intervention a finding needs.
pub enum FindingDisposition {
    /// A tool can fix it without a decision.
    Mechanical,
    /// Worth retrying unchanged; the cause was transient.
    Retryable,
    /// Needs a human to decide what correct means.
    RequiresJudgment,
    /// The build target is at fault, not the recipe.
    TargetRepair,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
/// How far a finding has been taken.
pub enum FindingStatus {
    #[default]
    /// Nobody has taken it.
    Open,
    /// Claimed by an owner who is working on it.
    InProgress,
    /// Closed with an action and evidence.
    Resolved,
    /// Overtaken by events, e.g. a later attempt stopped hitting it.
    Superseded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// What was done about a finding, and the proof.
pub struct FindingResolution {
    /// What was changed or decided.
    pub action: String,
    /// Why that is believed to have worked, in reviewable terms.
    pub evidence: String,
    #[serde(default)]
    /// Files or recipes touched.
    pub changes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// One thing that went wrong, classified so it can be routed.
pub struct BuildFinding {
    /// Stable identifier, used to claim and resolve it.
    pub id: String,
    /// What kind of failure it is.
    pub class: BuildFindingClass,
    /// What kind of intervention it needs.
    pub disposition: FindingDisposition,
    /// Build stage that failed.
    pub stage: String,
    /// Recipe being built.
    pub recipe: String,
    /// Target it was building on.
    pub target: String,
    /// One line a reviewer can triage from.
    pub summary: String,
    /// Captured output supporting the classification.
    pub evidence: String,
    /// The command that failed, so it can be rerun by hand.
    pub command: CommandPlan,
    /// Exit status, when the process produced one. Absent when it was
    /// killed or never started.
    pub exit_code: Option<i32>,
    /// Attempt number this arose on.
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Noise-stripped causal line used to detect a stuck retry loop.
    pub signature: Option<String>,
    #[serde(default)]
    /// Build/test metadata so results stay qualified by optarch and hardware.
    pub execution_context: ExecutionContext,
    #[serde(default)]
    /// How far it has been taken.
    pub status: FindingStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Who claimed it, while it is in progress.
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// What closed it, once it is resolved.
    pub resolution: Option<FindingResolution>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
/// What has actually been demonstrated, in increasing strength.
///
/// Each rung is a separate claim: solving is not building, and building is not
/// evidence that the installed binaries run.
pub struct ClaimLadder {
    /// Dependencies were selected successfully.
    pub resolves: bool,
    /// The recipes built.
    pub builds: bool,
    /// The declared binaries were run and behaved.
    pub binary_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Build/test metadata required to qualify pass/fail claims.
pub struct ExecutionContext {
    /// EasyBuild optarch setting active for this run.
    pub optarch: String,
    /// CPU model reported by the build runtime.
    pub cpu_model: String,
    /// Architecture reported by the build runtime.
    pub arch: String,
}

impl Default for ExecutionContext {
    fn default() -> Self {
        Self {
            optarch: "unknown".into(),
            cpu_model: "unknown".into(),
            arch: "unknown".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// One entry in the campaign history.
pub struct CampaignEvent {
    /// Attempt this belongs to.
    pub attempt: u32,
    /// Status after the event.
    pub status: CampaignStatus,
    /// Recipe in play, when the event concerned one.
    pub recipe: Option<String>,
    /// What happened.
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// The durable record of a campaign, rewritten under a lock.
pub struct CampaignState {
    /// Must equal [`CAMPAIGN_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Package being built.
    pub package: String,
    /// Package version.
    pub version: String,
    /// Bundle the recipes came from.
    pub bundle: String,
    /// Target the build runs on.
    pub target: String,
    /// Where the campaign has got to.
    pub status: CampaignStatus,
    /// How many attempts have been made.
    pub attempts: u32,
    /// What has been demonstrated so far.
    pub claims: ClaimLadder,
    #[serde(default)]
    /// Build/test metadata qualifying recorded outcomes.
    pub execution_context: ExecutionContext,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Recipe in flight, while one is.
    pub current_recipe: Option<String>,
    #[serde(default)]
    /// Everything that went wrong, open and closed alike.
    pub findings: Vec<BuildFinding>,
    #[serde(default)]
    /// Ordered record of what happened.
    pub history: Vec<CampaignEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// SHA-256 of the bundle lock files. A recipe edit that does not change
    /// SAT keeps this identity; a new lock is a new DAG.
    pub lock_identity: Option<String>,
    /// First attempt that belongs to [`Self::lock_identity`]. Findings from
    /// earlier attempts are a previous DAG and do not count toward stuck.
    #[serde(default, skip_serializing_if = "u32_is_zero")]
    pub lock_epoch_start_attempt: u32,
}

/// Run a campaign to completion or to its first unresolved failure.
///
/// Takes the state file lock for the duration, so a second campaign against
/// the same state fails with [`CampaignError::Busy`] rather than interleaving
/// writes with the first.
pub fn run_campaign(request: &CampaignRequest) -> Result<CampaignState, CampaignError> {
    run_campaign_checked(request, None)
}

/// Run a campaign whose bundle may name only `programs` as verification
/// programs.
///
/// `package.plan.json` states each verification command as a program and its
/// arguments, and the campaign runs them on the target. A caller that did not
/// write the bundle itself passes the programs its operator accepts. A
/// verification program that is not one bare name from that list fails with
/// [`CampaignError::VerificationProgram`] before the state file is written
/// and before any recipe builds. An empty list refuses every bundle that has
/// a verification command.
pub fn run_campaign_with_verification_programs(
    request: &CampaignRequest,
    programs: &[String],
) -> Result<CampaignState, CampaignError> {
    run_campaign_checked(request, Some(programs))
}

/// True for one word that names a program: letters, digits, `.`, `_`, `+`
/// and `-`, not starting with `.` or `-`. A path, a shell word and a
/// `{token}` template are not bare names.
fn is_bare_program_name(program: &str) -> bool {
    !program.is_empty()
        && !program.starts_with(['.', '-'])
        && program
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-'))
}

fn check_verification_programs(manifest: &Value, programs: &[String]) -> Result<(), CampaignError> {
    for profile in verification_profiles(manifest)? {
        for verification in &profile.verification_commands {
            let program = &verification.program;
            let reason = if !is_bare_program_name(program) {
                "it is not a bare program name"
            } else if !programs.iter().any(|allowed| allowed == program) {
                "the operator's list of verification programs does not name it"
            } else {
                continue;
            };
            return Err(CampaignError::VerificationProgram {
                program: program.clone(),
                profile: profile.name.clone(),
                reason: reason.to_string(),
            });
        }
    }
    Ok(())
}

fn run_campaign_checked(
    request: &CampaignRequest,
    verification_programs: Option<&[String]>,
) -> Result<CampaignState, CampaignError> {
    let _lock = CampaignLock::acquire(&request.state_path)?;
    let manifest_path = request.bundle.join("package.plan.json");
    let manifest: Value = read_json(&manifest_path)?;
    if let Some(programs) = verification_programs {
        check_verification_programs(&manifest, programs)?;
    }
    let package = manifest
        .pointer("/package/name")
        .and_then(Value::as_str)
        .ok_or_else(|| CampaignError::InvalidBundle("manifest has no package.name".into()))?;
    let version = manifest
        .pointer("/package/version")
        .and_then(Value::as_str)
        .ok_or_else(|| CampaignError::InvalidBundle("manifest has no package.version".into()))?;
    let recipes = load_campaign_recipes(&request.bundle)?;
    if recipes.is_empty() {
        return Err(CampaignError::InvalidBundle(
            "bundle has no EasyBuild recipes".into(),
        ));
    }
    let locks = discover_files(&request.bundle.join("locks"), "json")?;
    if locks.is_empty() {
        return Err(CampaignError::InvalidBundle(
            "bundle has no Resolvo profile locks".into(),
        ));
    }

    let mut state = if request.state_path.is_file() {
        let state: CampaignState = read_json(&request.state_path)?;
        if state.schema_version != CAMPAIGN_SCHEMA_VERSION {
            return Err(CampaignError::UnsupportedSchema(state.schema_version));
        }
        if state.package != package || state.version != version {
            return Err(CampaignError::StateIdentity);
        }
        state
    } else {
        CampaignState {
            schema_version: CAMPAIGN_SCHEMA_VERSION,
            package: package.into(),
            version: version.into(),
            bundle: request.bundle.display().to_string(),
            target: request.target.name.clone(),
            status: CampaignStatus::Planned,
            attempts: 0,
            claims: ClaimLadder {
                resolves: true,
                builds: false,
                binary_verified: false,
            },
            execution_context: ExecutionContext::default(),
            current_recipe: None,
            findings: Vec::new(),
            history: Vec::new(),
            lock_identity: None,
            lock_epoch_start_attempt: 0,
        }
    };

    let identity = lock_identity(&locks);
    if let (Some(previous), Some(current)) = (state.lock_identity.as_ref(), identity.as_ref()) {
        if previous != current {
            state.history.push(CampaignEvent {
                attempt: state.attempts,
                status: state.status,
                recipe: None,
                detail: format!("lock identity changed from {previous} to {current}"),
            });
            // Next attempt is the first one on the new DAG.
            state.lock_epoch_start_attempt = state.attempts + 1;
        }
    }
    state.lock_identity = identity;

    record_interrupted_attempt(&mut state, &request.state_path);
    state.attempts += 1;
    let run_target =
        target_with_fresh_installpath(&request.target, package, version, state.attempts);
    let execution_context = probe_execution_context(&run_target);
    let attempt_installpath = run_target
        .easybuild
        .environment
        .get("EASYBUILD_INSTALLPATH")
        .cloned()
        .unwrap_or_else(|| "<unset>".into());
    state.target = run_target.name.clone();
    state.status = CampaignStatus::Running;
    state.claims.builds = false;
    state.claims.binary_verified = false;
    state.execution_context = execution_context.clone();
    state.history.push(CampaignEvent {
        attempt: state.attempts,
        status: CampaignStatus::Running,
        recipe: None,
        detail: format!(
            "build evaluation on {} with fresh installpath {}",
            run_target.name, attempt_installpath
        ),
    });
    write_state(&request.state_path, &state)?;

    for recipe in &recipes {
        let relative_recipe = recipe
            .strip_prefix(&request.bundle)
            .map_err(|_| CampaignError::InvalidBundle("recipe is outside bundle".into()))?;
        let recipe_text = relative_recipe.display().to_string();
        let preflight = resolve_easyconfig_file(recipe)
            .map_err(|error| error.to_string())
            .and_then(|resolved| {
                packaging_gate(&resolved, &[])
                    .map_err(|errors| format!("packaging gate failed: {}", errors.join("; ")))
            });
        if let Err(evidence) = preflight {
            let class = if evidence.contains("checksum") {
                BuildFindingClass::Checksum
            } else {
                BuildFindingClass::Unknown
            };
            state.findings.push(BuildFinding {
                id: format!(
                    "attempt:{}:finding:{}",
                    state.attempts,
                    state.findings.len() + 1
                ),
                class,
                disposition: disposition(class),
                stage: "preflight".into(),
                recipe: recipe_text.clone(),
                target: run_target.name.clone(),
                summary: "recipe packaging preflight failed".into(),
                evidence: evidence.clone(),
                command: CommandPlan {
                    program: "recipe-metadata-gate".into(),
                    args: vec![recipe.display().to_string()],
                },
                exit_code: None,
                attempt: state.attempts,
                signature: Some(failure_signature(&evidence)),
                execution_context: execution_context.clone(),
                status: FindingStatus::Open,
                owner: None,
                resolution: None,
            });
            state.status = CampaignStatus::Failed;
            state.current_recipe = None;
            state.history.push(CampaignEvent {
                attempt: state.attempts,
                status: CampaignStatus::Failed,
                recipe: Some(recipe_text),
                detail: stuck_detail(
                    &state,
                    format!("classified packaging preflight failure as {class}"),
                ),
            });
            write_state(&request.state_path, &state)?;
            return Ok(state);
        }
        supersede_findings(&mut state, "preflight", &recipe_text);
    }

    let staged_bundle = match run_target.stage_bundle(&request.bundle) {
        Ok(path) => path,
        Err(error) => {
            let evidence = error.to_string();
            state.findings.push(BuildFinding {
                id: format!(
                    "attempt:{}:finding:{}",
                    state.attempts,
                    state.findings.len() + 1
                ),
                class: BuildFindingClass::Transport,
                disposition: FindingDisposition::TargetRepair,
                stage: "stage".into(),
                recipe: String::new(),
                target: run_target.name.clone(),
                summary: "package bundle staging failed".into(),
                evidence: evidence.clone(),
                command: CommandPlan {
                    program: "stage-bundle".into(),
                    args: vec![request.bundle.display().to_string()],
                },
                exit_code: None,
                attempt: state.attempts,
                signature: Some(failure_signature(&evidence)),
                execution_context: execution_context.clone(),
                status: FindingStatus::Open,
                owner: None,
                resolution: None,
            });
            state.status = CampaignStatus::Failed;
            state.current_recipe = None;
            state.history.push(CampaignEvent {
                attempt: state.attempts,
                status: CampaignStatus::Failed,
                recipe: None,
                detail: stuck_detail(
                    &state,
                    "classified bundle staging failure as transport".to_string(),
                ),
            });
            write_state(&request.state_path, &state)?;
            return Ok(state);
        }
    };
    supersede_findings(&mut state, "stage", "");

    let tmpdir_check = run_target.easybuild_tmpdir_preflight_command();
    let tmpdir_output = match run_target.run_easybuild_tmpdir_preflight() {
        Ok(output) => output,
        Err(error) => {
            record_target_command_failure(
                &mut state,
                &run_target,
                "preflight",
                "",
                tmpdir_check,
                &error,
                &execution_context,
            );
            state.current_recipe = None;
            write_state(&request.state_path, &state)?;
            return Ok(state);
        }
    };
    if !tmpdir_output.status.success() {
        let stdout = String::from_utf8_lossy(&tmpdir_output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&tmpdir_output.stderr).into_owned();
        state.findings.push(BuildFinding {
            id: format!(
                "attempt:{}:finding:{}",
                state.attempts,
                state.findings.len() + 1
            ),
            class: BuildFindingClass::Resource,
            disposition: FindingDisposition::Retryable,
            stage: "preflight".into(),
            recipe: String::new(),
            target: run_target.name.clone(),
            summary: "EASYBUILD_TMPDIR preflight failed (missing path, no write access, or no space/inodes)".into(),
            evidence: format!(
                "stdout:\n{}\nstderr:\n{}",
                stdout.trim_end(),
                stderr.trim_end()
            ),
            command: tmpdir_check,
            exit_code: tmpdir_output.status.code(),
            attempt: state.attempts,
            signature: Some(failure_signature(&format!("{stdout}\n{stderr}"))),
                execution_context: execution_context.clone(),
            status: FindingStatus::Open,
            owner: None,
            resolution: None,
        });
        state.status = CampaignStatus::Failed;
        state.current_recipe = None;
        state.history.push(CampaignEvent {
            attempt: state.attempts,
            status: CampaignStatus::Failed,
            recipe: None,
            detail: "classified EASYBUILD_TMPDIR preflight failure as Resource".into(),
        });
        write_state(&request.state_path, &state)?;
        return Ok(state);
    }
    state.history.push(CampaignEvent {
        attempt: state.attempts,
        status: CampaignStatus::Running,
        recipe: None,
        detail: "EASYBUILD_TMPDIR preflight succeeded".into(),
    });

    // Every easyblock module the bundle ships, at its staged path. A recipe
    // whose class lives here cannot start without them.
    let staged_easyblocks = bundle_easyblocks(&request.bundle)
        .into_iter()
        .filter_map(|path| {
            path.strip_prefix(&request.bundle).ok().map(|relative| {
                Path::new(&staged_bundle)
                    .join(relative)
                    .display()
                    .to_string()
            })
        })
        .collect::<Vec<_>>();
    for recipe in recipes {
        let relative_recipe = recipe
            .strip_prefix(&request.bundle)
            .map_err(|_| CampaignError::InvalidBundle("recipe is outside bundle".into()))?;
        let recipe_text = relative_recipe.display().to_string();
        let staged_recipe = Path::new(&staged_bundle).join(relative_recipe);
        state.current_recipe = Some(recipe_text.clone());
        write_state(&request.state_path, &state)?;
        let staged_overlay = Path::new(&staged_bundle)
            .join("easyconfigs")
            .display()
            .to_string();
        let command = run_target.build_command_with_overlay(
            &staged_recipe.display().to_string(),
            &[staged_overlay],
            &staged_easyblocks,
        );
        let output = match command.execute() {
            Ok(output) => output,
            Err(error) => {
                record_target_command_failure(
                    &mut state,
                    &run_target,
                    "build",
                    &recipe_text,
                    command,
                    &error,
                    &execution_context,
                );
                state.current_recipe = None;
                write_state(&request.state_path, &state)?;
                return Ok(state);
            }
        };
        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            let evidence = build_failure_evidence(&run_target, &stdout, &stderr);
            let class = classify_build_failure("build", &evidence, "", output.status.code());
            state.findings.push(BuildFinding {
                id: format!(
                    "attempt:{}:finding:{}",
                    state.attempts,
                    state.findings.len() + 1
                ),
                class,
                disposition: disposition(class),
                stage: "build".into(),
                recipe: recipe_text.clone(),
                target: run_target.name.clone(),
                summary: finding_summary(class, output.status.code()),
                evidence: evidence.clone(),
                command,
                exit_code: output.status.code(),
                attempt: state.attempts,
                signature: Some(failure_signature(&evidence)),
                execution_context: execution_context.clone(),
                status: FindingStatus::Open,
                owner: None,
                resolution: None,
            });
            state.status = CampaignStatus::Failed;
            state.current_recipe = None;
            state.history.push(CampaignEvent {
                attempt: state.attempts,
                status: CampaignStatus::Failed,
                recipe: Some(recipe_text),
                detail: stuck_detail(&state, format!("classified build failure as {class}")),
            });
            write_state(&request.state_path, &state)?;
            return Ok(state);
        }
        state.history.push(CampaignEvent {
            attempt: state.attempts,
            status: CampaignStatus::Running,
            recipe: Some(recipe_text.clone()),
            detail: format!(
                "EasyBuild command succeeded (optarch={}, arch={}, cpu={})",
                execution_context.optarch, execution_context.arch, execution_context.cpu_model
            ),
        });
        supersede_findings(&mut state, "build", &recipe_text);
    }

    state.current_recipe = None;
    state.claims.builds = true;
    write_state(&request.state_path, &state)?;

    let verification_profiles = verification_profiles(&manifest)?;
    let verification_count = verification_profiles
        .iter()
        .map(|profile| profile.verification_commands.len())
        .sum::<usize>();
    for profile in verification_profiles {
        let module = module_name(&manifest, package, version, &profile)?;
        for verification in &profile.verification_commands {
            let program = expand_verification_token(
                &verification.program,
                &module,
                package,
                version,
                &profile,
            );
            let args = verification
                .args
                .iter()
                .map(|argument| {
                    expand_verification_token(argument, &module, package, version, &profile)
                })
                .collect::<Vec<_>>();
            let command = run_target.verification_command(&program, &args);
            let output = match command.execute() {
                Ok(output) => output,
                Err(error) => {
                    record_target_command_failure(
                        &mut state,
                        &run_target,
                        "verify",
                        &format!("profile:{}", profile.name),
                        command,
                        &error,
                        &execution_context,
                    );
                    write_state(&request.state_path, &state)?;
                    return Ok(state);
                }
            };
            if !output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
                let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
                let class =
                    classify_build_failure("verify", &stdout, &stderr, output.status.code());
                state.findings.push(BuildFinding {
                    id: format!(
                        "attempt:{}:finding:{}",
                        state.attempts,
                        state.findings.len() + 1
                    ),
                    class,
                    disposition: disposition(class),
                    stage: "verify".into(),
                    recipe: format!("profile:{}", profile.name),
                    target: run_target.name.clone(),
                    summary: format!(
                        "binary verification failed for profile {} ({})",
                        profile.name,
                        exit_status(output.status.code())
                    ),
                    evidence: format!("module={module}\n{}", compact_evidence(&stdout, &stderr)),
                    command,
                    exit_code: output.status.code(),
                    attempt: state.attempts,
                    signature: Some(failure_signature(&format!("{stdout}\n{stderr}"))),
                    execution_context: execution_context.clone(),
                    status: FindingStatus::Open,
                    owner: None,
                    resolution: None,
                });
                state.status = CampaignStatus::Failed;
                state.history.push(CampaignEvent {
                    attempt: state.attempts,
                    status: CampaignStatus::Failed,
                    recipe: Some(format!("profile:{}", profile.name)),
                    detail: stuck_detail(
                        &state,
                        format!("classified binary verification failure as {class}"),
                    ),
                });
                write_state(&request.state_path, &state)?;
                return Ok(state);
            }
            state.history.push(CampaignEvent {
                attempt: state.attempts,
                status: CampaignStatus::Running,
                recipe: Some(format!("profile:{}", profile.name)),
                detail: format!(
                    "binary verification succeeded for module {module} (optarch={}, arch={}, cpu={})",
                    execution_context.optarch, execution_context.arch, execution_context.cpu_model
                ),
            });
            supersede_findings(&mut state, "verify", &format!("profile:{}", profile.name));
            write_state(&request.state_path, &state)?;
        }
    }

    state.status = CampaignStatus::Completed;
    state.claims.binary_verified = verification_count > 0;
    state.history.push(CampaignEvent {
        attempt: state.attempts,
        status: CampaignStatus::Completed,
        recipe: None,
        detail: if verification_count > 0 {
            format!(
                "all EasyBuild and binary verification commands succeeded (optarch={}, arch={}, cpu={})",
                execution_context.optarch, execution_context.arch, execution_context.cpu_model
            )
        } else {
            format!(
                "all EasyBuild commands succeeded; no binary verification commands declared (optarch={}, arch={}, cpu={})",
                execution_context.optarch, execution_context.arch, execution_context.cpu_model
            )
        },
    });
    write_state(&request.state_path, &state)?;
    Ok(state)
}

fn probe_execution_context(target: &BuildTarget) -> ExecutionContext {
    let optarch = target
        .easybuild
        .environment
        .get("EASYBUILD_OPTARCH")
        .cloned()
        .or_else(|| target.easybuild.environment.get("EB_OPTARCH").cloned())
        .unwrap_or_else(|| "native (EasyBuild default)".into());
    let mut context = ExecutionContext {
        optarch,
        ..ExecutionContext::default()
    };
    if let Some((arch, cpu_model)) = target.probe_execution_fingerprint() {
        if !arch.is_empty() {
            context.arch = arch;
        }
        if !cpu_model.is_empty() {
            context.cpu_model = cpu_model;
        }
    }
    context
}

fn target_with_fresh_installpath(
    target: &BuildTarget,
    package: &str,
    version: &str,
    attempt: u32,
) -> BuildTarget {
    let mut next = target.clone();
    let installpath = fresh_installpath(&next.easybuild.work_root, package, version, attempt);
    next.easybuild
        .environment
        .insert("EASYBUILD_INSTALLPATH".into(), installpath);
    next
}

fn fresh_installpath(work_root: &str, package: &str, version: &str, attempt: u32) -> String {
    format!(
        "{work_root}/install-attempts/{}-{}/attempt-{attempt}",
        sanitize_path_component(package),
        sanitize_path_component(version)
    )
}

fn sanitize_path_component(value: &str) -> String {
    let sanitized = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.') {
                character
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    if sanitized.is_empty() {
        "unknown".into()
    } else {
        sanitized
    }
}

fn record_interrupted_attempt(state: &mut CampaignState, state_path: &Path) {
    if state.status != CampaignStatus::Running {
        return;
    }
    let recipe = state.current_recipe.take().unwrap_or_default();
    let attempt = state.attempts;
    state.findings.push(BuildFinding {
        id: format!("attempt:{attempt}:finding:{}", state.findings.len() + 1),
        class: BuildFindingClass::Interrupted,
        disposition: FindingDisposition::Retryable,
        stage: "campaign".into(),
        recipe: recipe.clone(),
        target: state.target.clone(),
        summary: "campaign controller exited before recording a terminal state".into(),
        evidence: "an exclusive campaign lock was acquired while the persisted state was running"
            .into(),
        command: CommandPlan {
            program: "campaign-controller".into(),
            args: vec![state_path.display().to_string()],
        },
        exit_code: None,
        attempt,
        signature: None,
        execution_context: state.execution_context.clone(),
        status: FindingStatus::Superseded,
        owner: None,
        resolution: Some(FindingResolution {
            action: "resumed campaign after controller interruption".into(),
            evidence: "the new controller acquired the exclusive campaign lock".into(),
            changes: Vec::new(),
        }),
    });
    state.history.push(CampaignEvent {
        attempt,
        status: CampaignStatus::Failed,
        recipe: (!recipe.is_empty()).then_some(recipe),
        detail: "recorded interrupted campaign controller".into(),
    });
}

/// Take ownership of an open finding.
///
/// Fails when another owner already holds it, so two people cannot both
/// believe they are fixing the same failure.
pub fn claim_finding(
    state_path: &Path,
    finding_id: &str,
    owner: &str,
) -> Result<CampaignState, CampaignError> {
    let _lock = CampaignLock::acquire(state_path)?;
    let mut state: CampaignState = read_json(state_path)?;
    let finding = state
        .findings
        .iter_mut()
        .find(|finding| finding.id == finding_id)
        .ok_or_else(|| CampaignError::FindingNotFound(finding_id.into()))?;
    match finding.status {
        FindingStatus::Open => {
            finding.status = FindingStatus::InProgress;
            finding.owner = Some(owner.into());
        }
        FindingStatus::InProgress if finding.owner.as_deref() == Some(owner) => {}
        FindingStatus::InProgress => {
            return Err(CampaignError::FindingOwned {
                id: finding_id.into(),
                owner: finding.owner.clone().unwrap_or_else(|| "unknown".into()),
            });
        }
        status => {
            return Err(CampaignError::FindingState {
                id: finding_id.into(),
                status,
            });
        }
    }
    write_state(state_path, &state)?;
    Ok(state)
}

/// Close a finding with an action and its evidence.
///
/// Only the owner may close it, and only while it is in progress.
pub fn resolve_finding(
    state_path: &Path,
    finding_id: &str,
    owner: &str,
    resolution: FindingResolution,
) -> Result<CampaignState, CampaignError> {
    let _lock = CampaignLock::acquire(state_path)?;
    let mut state: CampaignState = read_json(state_path)?;
    let finding = state
        .findings
        .iter_mut()
        .find(|finding| finding.id == finding_id)
        .ok_or_else(|| CampaignError::FindingNotFound(finding_id.into()))?;
    if finding.status != FindingStatus::InProgress {
        return Err(CampaignError::FindingState {
            id: finding_id.into(),
            status: finding.status,
        });
    }
    if finding.owner.as_deref() != Some(owner) {
        return Err(CampaignError::FindingOwned {
            id: finding_id.into(),
            owner: finding.owner.clone().unwrap_or_else(|| "unknown".into()),
        });
    }
    finding.status = FindingStatus::Resolved;
    finding.resolution = Some(resolution);
    write_state(state_path, &state)?;
    Ok(state)
}

fn supersede_findings(state: &mut CampaignState, stage: &str, recipe: &str) {
    for finding in &mut state.findings {
        if finding.stage == stage
            && finding.recipe == recipe
            && matches!(
                finding.status,
                FindingStatus::Open | FindingStatus::InProgress
            )
        {
            finding.status = FindingStatus::Superseded;
            finding.resolution.get_or_insert_with(|| FindingResolution {
                action: "successful campaign retry superseded this finding".into(),
                evidence: format!("attempt {} succeeded at stage {stage}", state.attempts),
                changes: Vec::new(),
            });
        }
    }
}

/// Classify a failed build stage from its output.
///
/// Routing depends on this: the class decides whether a failure is worth
/// retrying, needs a recipe change, or means the target itself is broken.
pub fn classify_build_failure(
    stage: &str,
    stdout: &str,
    stderr: &str,
    exit_code: Option<i32>,
) -> BuildFindingClass {
    let text = format!("{stage}\n{stdout}\n{stderr}").to_ascii_lowercase();
    // EasyBuild wraps its messages at 80 columns, so a phrase can straddle a
    // line break; the flattened text reads them whole.
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    // `--accept-eula-for` is only ever printed as the way out of this refusal.
    let license_refused = flat.contains("end user license agreement (eula)")
        && flat.contains("is currently not accepted")
        || flat.contains("add --accept-eula-for=");
    // The robot could not find a recipe or module for a dependency, before
    // anything was built: `ERROR: Missing dependencies: Boost/1.92.0-gfbf-2026.1
    // (no easyconfig file or existing module found)`. A PEP 517 backend that
    // is not installed is the same gap one level down.
    let unresolved_dependency = flat.contains("missing dependencies:")
        || flat.contains("irresolvable dependencies encountered")
        || flat.contains("no easyconfig file or existing module found")
        || flat.contains("backendunavailable: cannot import");
    let missing_executable = text.contains("no such file or directory")
        && (text.contains("could not execute process")
            || text.contains("never executed")
            || text.contains("command not found")
            || text.contains("executable file not found")
            || text.contains("env:")
            || exit_code == Some(127));
    let checksum_failure = text.lines().any(|line| {
        line.contains("checksum mismatch")
            || line.contains("checksums do not match")
            || line.contains("checksum failed")
            || line.contains("checksum verification")
                && (line.contains("failed") || line.contains("failure"))
    });
    let source_failure = text.contains("failed to download")
        || text.contains("download failed")
        || text.contains("unable to download")
        || text.contains("could not download")
        || text.contains("couldn't find file") && text.contains("downloading it didn't work");
    let patch_failure = text.contains("failed to apply patch")
        || text.contains("could not apply patch")
        || text.contains("couldn't apply patch")
        || text.contains("can't find file to patch")
        || text.contains("patch failed")
        || text.contains("hunk #") && text.contains("failed");
    // `OSError: [Errno 28] No space left on device`, `Disk quota exceeded`.
    let disk_full = text.contains("no space left on device") || text.contains("quota exceeded");
    if text.contains("ssh:")
        || text.contains("connection refused")
        || text.contains("connection timed out")
    {
        BuildFindingClass::Transport
    } else if text.contains("slurm") && (text.contains("error") || text.contains("invalid")) {
        if text.contains("oom") || text.contains("out of memory") || disk_full {
            BuildFindingClass::Resource
        } else {
            BuildFindingClass::Executor
        }
    } else if text.contains("oom-kill")
        || text.contains("out of memory")
        || text.contains("virtual memory exhausted")
        || text.contains("killed signal terminated program")
        || disk_full
    {
        BuildFindingClass::Resource
    } else if license_refused {
        BuildFindingClass::License
    } else if unresolved_dependency {
        BuildFindingClass::DependencyMissing
    } else if (text.contains("glibc_") && text.contains("not found")) || missing_executable {
        BuildFindingClass::Runtime
    } else if stage.eq_ignore_ascii_case("verify") {
        // A profile's verification command runs the installed module, so
        // nothing in its output is a fetch, patch, configure, compile or
        // install step failing: Lmod's `error:` line is the module not
        // loading.
        if text.contains("timed out") || exit_code == Some(124) {
            BuildFindingClass::Timeout
        } else {
            BuildFindingClass::Sanity
        }
    } else if checksum_failure {
        BuildFindingClass::Checksum
    } else if source_failure {
        BuildFindingClass::Source
    } else if patch_failure {
        BuildFindingClass::Patch
    } else if text.contains("no such file or directory")
        && (text.contains("fatal error") || text.contains("header"))
    {
        BuildFindingClass::DependencyMissing
    } else if text.contains("cmake error")
        || text.contains("configure: error")
        || text.contains("meson.build:")
    {
        BuildFindingClass::Configure
    } else if text.contains("undefined reference") || text.contains("ld: cannot find") {
        BuildFindingClass::Link
    } else if text.contains("tests failed")
        || text.contains("test failed")
        || text.contains("ctest") && text.contains("failed")
    {
        BuildFindingClass::Test
    } else if text.contains("sanity check failed") {
        BuildFindingClass::Sanity
    } else if let Some(class) = easybuild_failed_step(&flat) {
        class
    } else if text.contains("error:")
        || text.contains("compilation terminated")
        || stage.eq_ignore_ascii_case("build") && text.contains("make") && text.contains("***")
    {
        BuildFindingClass::Compile
    } else if text.contains("install") && text.contains("failed") {
        BuildFindingClass::Install
    } else if text.contains("timed out") || exit_code == Some(124) {
        BuildFindingClass::Timeout
    } else {
        BuildFindingClass::Unknown
    }
}

/// The class of the EasyBuild step a failed installation names:
/// `FAILED: Installation ended unsuccessfully: shell command '...' failed with
/// exit code 2 in install step for PuLP-4.2.0-foss-2026.1.eb`. EasyBuild's
/// `ERROR:` banner is printed for a failure in any step, so it says nothing
/// about compiling; the step does.
fn easybuild_failed_step(flat: &str) -> Option<BuildFindingClass> {
    const STEPS: &[(&str, BuildFindingClass)] = &[
        ("fetch", BuildFindingClass::Source),
        ("extract", BuildFindingClass::Source),
        ("patch", BuildFindingClass::Patch),
        ("configure", BuildFindingClass::Configure),
        ("build", BuildFindingClass::Compile),
        ("test", BuildFindingClass::Test),
        ("install", BuildFindingClass::Install),
        ("sanity check", BuildFindingClass::Sanity),
        ("sanitycheck", BuildFindingClass::Sanity),
    ];
    let failure = flat.find("installation ended unsuccessfully")?;
    let message = &flat[failure..];
    STEPS
        .iter()
        .filter_map(|(step, class)| {
            message
                .find(&format!(" in {step} step"))
                .map(|at| (at, *class))
        })
        .min_by_key(|(at, _)| *at)
        .map(|(_, class)| class)
}

fn record_target_command_failure(
    state: &mut CampaignState,
    target: &BuildTarget,
    stage: &str,
    recipe: &str,
    command: CommandPlan,
    error: &TargetError,
    execution_context: &ExecutionContext,
) {
    let class = classify_target_command_failure(target, error);
    state.findings.push(BuildFinding {
        id: format!(
            "attempt:{}:finding:{}",
            state.attempts,
            state.findings.len() + 1
        ),
        class,
        disposition: disposition(class),
        stage: stage.into(),
        recipe: recipe.into(),
        target: target.name.clone(),
        summary: format!("{class} target command could not start"),
        evidence: error.to_string(),
        command,
        exit_code: None,
        attempt: state.attempts,
        signature: Some(failure_signature(&error.to_string())),
        execution_context: execution_context.clone(),
        status: FindingStatus::Open,
        owner: None,
        resolution: None,
    });
    state.status = CampaignStatus::Failed;
    state.history.push(CampaignEvent {
        attempt: state.attempts,
        status: CampaignStatus::Failed,
        recipe: Some(recipe.into()),
        detail: format!("classified target command failure as {class}"),
    });
}

fn classify_target_command_failure(target: &BuildTarget, error: &TargetError) -> BuildFindingClass {
    let program = match error {
        TargetError::Spawn(program, _) | TargetError::CommandFailed { program, .. } => program,
        _ => return BuildFindingClass::Unknown,
    };
    if matches!(
        &target.transport,
        TargetTransport::Ssh { command, .. } if command == program
    ) {
        return BuildFindingClass::Transport;
    }
    if matches!(
        &target.executor,
        TargetExecutor::Slurm { command, .. } if command == program
    ) {
        return BuildFindingClass::Executor;
    }
    if matches!(
        &target.runtime,
        TargetRuntime::Podman { command, .. }
            | TargetRuntime::Docker { command, .. }
            | TargetRuntime::Eessi { command, .. }
            if command == program
    ) {
        return BuildFindingClass::Runtime;
    }
    BuildFindingClass::Runtime
}

fn verification_profiles(manifest: &Value) -> Result<Vec<ProductProfile>, CampaignError> {
    manifest
        .get("profiles")
        .and_then(Value::as_array)
        .map(|profiles| {
            profiles
                .iter()
                .cloned()
                .map(|profile| {
                    serde_json::from_value(profile).map_err(|error| {
                        CampaignError::InvalidBundle(format!("invalid product profile: {error}"))
                    })
                })
                .collect()
        })
        .unwrap_or_else(|| Ok(Vec::new()))
}

fn module_name(
    manifest: &Value,
    package: &str,
    version: &str,
    profile: &ProductProfile,
) -> Result<String, CampaignError> {
    let toolchain_name = manifest
        .pointer("/build/toolchain/name")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CampaignError::InvalidBundle(
                "manifest with verification commands has no build.toolchain.name".into(),
            )
        })?;
    let toolchain_version = manifest
        .pointer("/build/toolchain/version")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            CampaignError::InvalidBundle(
                "manifest with verification commands has no build.toolchain.version".into(),
            )
        })?;
    if toolchain_name.eq_ignore_ascii_case("system") {
        Ok(format!(
            "{package}/{version}{}",
            profile.versionsuffix.join("")
        ))
    } else {
        Ok(format!(
            "{package}/{version}{}-{toolchain_name}-{toolchain_version}",
            profile.versionsuffix.join("")
        ))
    }
}

fn expand_verification_token(
    token: &str,
    module: &str,
    package: &str,
    version: &str,
    profile: &ProductProfile,
) -> String {
    token
        .replace("{module}", module)
        .replace("{package}", package)
        .replace("{version}", version)
        .replace("{profile}", &profile.name)
        .replace("{versionsuffix}", &profile.versionsuffix.join(""))
}

fn disposition(class: BuildFindingClass) -> FindingDisposition {
    match class {
        BuildFindingClass::Transport | BuildFindingClass::Executor | BuildFindingClass::Runtime => {
            FindingDisposition::TargetRepair
        }
        BuildFindingClass::Interrupted
        | BuildFindingClass::Resource
        | BuildFindingClass::Timeout => FindingDisposition::Retryable,
        BuildFindingClass::Checksum => FindingDisposition::Mechanical,
        _ => FindingDisposition::RequiresJudgment,
    }
}

fn finding_summary(class: BuildFindingClass, exit_code: Option<i32>) -> String {
    format!(
        "{class} failure from EasyBuild command ({})",
        exit_status(exit_code)
    )
}

fn exit_status(exit_code: Option<i32>) -> String {
    match exit_code {
        Some(code) => format!("exit {code}"),
        None => "no exit status".into(),
    }
}

fn compact_evidence(stdout: &str, stderr: &str) -> String {
    let combined = format!("stdout:\n{stdout}\nstderr:\n{stderr}");
    let lines = combined.lines().collect::<Vec<_>>();
    let start = lines.len().saturating_sub(200);
    let mut compact = lines[start..].join("\n");
    if compact.len() > 64 * 1024 {
        compact = compact
            .chars()
            .rev()
            .take(64 * 1024)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
    }
    compact
}

fn build_failure_evidence(target: &BuildTarget, stdout: &str, stderr: &str) -> String {
    let mut evidence = compact_evidence(stdout, stderr);
    let combined = format!("{stdout}\n{stderr}");
    let banner = easybuild_banner_fields(&combined);
    if !banner.is_empty() {
        evidence.push('\n');
        evidence.push_str(&banner);
    }
    let mut paths = easybuild_output_paths(&combined);
    for extra in easybuild_cmd_sh_sibling_outputs(&combined) {
        if !paths.contains(&extra) {
            paths.push(extra);
        }
    }
    for path in paths.into_iter().take(4) {
        let nested = if matches!(target.transport, TargetTransport::Local) {
            match std::fs::read_to_string(&path) {
                Ok(nested) => nested,
                Err(_) => match target.read_file(&path) {
                    Ok(nested) => nested,
                    Err(_) => continue,
                },
            }
        } else {
            match target.read_file(&path) {
                Ok(nested) => nested,
                Err(_) => match std::fs::read_to_string(&path) {
                    Ok(nested) => nested,
                    Err(_) => continue,
                },
            }
        };
        evidence.push_str(&format!(
            "\nEasyBuild command output {}:\n{}",
            path.display(),
            compact_evidence(&nested, "")
        ));
    }
    evidence
}

fn easybuild_banner_fields(output: &str) -> String {
    let mut fields = Vec::new();
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        let key = if lower.contains("full command") {
            "full command"
        } else if lower.contains("working directory") {
            "working directory"
        } else if lower.contains("interactive shell script") {
            "interactive shell script"
        } else if lower.contains("called from") {
            "called from"
        } else {
            continue;
        };
        let Some((_, rest)) = line.split_once("->") else {
            continue;
        };
        let rest = rest
            .split_once('\u{1b}')
            .map(|(path, _)| path)
            .unwrap_or(rest)
            .trim();
        if !rest.is_empty() {
            fields.push(format!("{key}: {rest}"));
        }
    }
    fields.join("\n")
}

fn easybuild_cmd_sh_sibling_outputs(output: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for line in output.lines() {
        if !line
            .to_ascii_lowercase()
            .contains("interactive shell script")
        {
            continue;
        }
        let Some((_, raw_path)) = line.rsplit_once("->") else {
            continue;
        };
        let raw_path = raw_path
            .split_once('\u{1b}')
            .map(|(path, _)| path)
            .unwrap_or(raw_path)
            .trim();
        if raw_path.is_empty() {
            continue;
        }
        let cmd = PathBuf::from(raw_path);
        if let Some(sibling) = cmd.parent().map(|parent| parent.join("out.txt")) {
            paths.push(sibling);
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Files EasyBuild names as `output (stdout + stderr) -> <path>` for a
/// failed shell command.
pub(crate) fn easybuild_output_paths(output: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for line in output.lines() {
        if !line.contains("output (stdout + stderr)") {
            continue;
        }
        let Some((_, raw_path)) = line.rsplit_once("->") else {
            continue;
        };
        let raw_path = raw_path
            .split_once('\u{1b}')
            .map(|(path, _)| path)
            .unwrap_or(raw_path)
            .trim();
        if !raw_path.is_empty() {
            paths.push(PathBuf::from(raw_path));
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Prefer declared closure build order; fall back to recursive easyconfig discovery.
fn load_campaign_recipes(bundle: &Path) -> Result<Vec<PathBuf>, CampaignError> {
    let build_order_path = bundle.join("build-order.json");
    if build_order_path.is_file() {
        return load_declared_build_order(bundle, &build_order_path);
    }
    discover_files(&bundle.join("easyconfigs"), "eb")
}

fn load_declared_build_order(
    bundle: &Path,
    build_order_path: &Path,
) -> Result<Vec<PathBuf>, CampaignError> {
    let document: Value = read_json(build_order_path)?;
    let schema_version = document
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            CampaignError::InvalidBundle("build-order.json missing schema_version".into())
        })?;
    if schema_version != 1 {
        return Err(CampaignError::InvalidBundle(format!(
            "unsupported build-order.json schema version {schema_version}"
        )));
    }
    let recipes = document
        .get("recipes")
        .and_then(Value::as_array)
        .ok_or_else(|| CampaignError::InvalidBundle("build-order.json missing recipes".into()))?;
    let mut paths = Vec::with_capacity(recipes.len());
    for entry in recipes {
        let relative = entry.as_str().ok_or_else(|| {
            CampaignError::InvalidBundle("build-order.json recipes must be strings".into())
        })?;
        if relative.is_empty() || Path::new(relative).is_absolute() {
            return Err(CampaignError::InvalidBundle(format!(
                "build-order recipe must be a non-empty relative path: {relative}"
            )));
        }
        if relative.split(['/', '\\']).any(|part| part == "..") {
            return Err(CampaignError::InvalidBundle(format!(
                "build-order recipe escapes bundle: {relative}"
            )));
        }
        let path = bundle.join(relative);
        if !path.is_file() {
            return Err(CampaignError::InvalidBundle(format!(
                "build-order recipe missing: {relative}"
            )));
        }
        paths.push(path);
    }
    Ok(paths)
}

fn discover_files(root: &Path, extension: &str) -> Result<Vec<PathBuf>, CampaignError> {
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory)
            .map_err(|error| CampaignError::Io(directory.clone(), error))?
        {
            let entry = entry.map_err(|error| CampaignError::Io(directory.clone(), error))?;
            let path = entry.path();
            if !crate::workspace_fs::link_stays_in_roots(&path) {
                continue;
            }
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().and_then(|value| value.to_str()) == Some(extension) {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, CampaignError> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| CampaignError::Io(path.to_path_buf(), error))?;
    serde_json::from_str(&text).map_err(|error| CampaignError::Json(path.to_path_buf(), error))
}

fn write_state(path: &Path, state: &CampaignState) -> Result<(), CampaignError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| CampaignError::Io(parent.to_path_buf(), error))?;
    }
    let mut text = serde_json::to_string_pretty(state)
        .map_err(|error| CampaignError::Json(path.to_path_buf(), error))?;
    text.push('\n');
    // The temporary file has a name of its own and is created with
    // `create_new`, so a file or a symbolic link that another account put
    // at a predictable name beside the state is never written through.
    crate::ledger::replace_file(path, text.as_bytes()).map_err(|error| {
        CampaignError::Io(
            path.to_path_buf(),
            std::io::Error::other(format!("{error:#}")),
        )
    })
}

/// Options for the campaign's lock files. A symbolic link at the path is an
/// error: opening through it would create or truncate the file it names.
fn lock_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
}

#[cfg(target_os = "linux")]
fn open_lock_file(
    path: &Path,
    read: bool,
    write: bool,
    truncate: bool,
) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let mut attempt = 0u8;
    loop {
        let mut probe = OpenOptions::new();
        probe
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        match probe.open(path) {
            Ok(held) => {
                if !held.metadata()?.is_file() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("{} is not a regular file", path.display()),
                    ));
                }
                let mut options = OpenOptions::new();
                options.read(read).write(write).truncate(truncate);
                options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
                let via = format!("/proc/self/fd/{}", held.as_raw_fd());
                return options.open(via);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && attempt < 2 => {
                let mut options = lock_file_options();
                options
                    .read(read)
                    .write(write)
                    .create_new(true)
                    .truncate(false);
                match options.open(path) {
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        attempt += 1;
                        continue;
                    }
                    other => return other,
                }
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn open_lock_file(
    path: &Path,
    read: bool,
    write: bool,
    truncate: bool,
) -> std::io::Result<std::fs::File> {
    match std::fs::symlink_metadata(path) {
        Ok(info) if !info.file_type().is_file() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    lock_file_options()
        .read(read)
        .write(write)
        .create(true)
        .truncate(truncate)
        .open(path)
}

fn refuse_lock_node(file: &std::fs::File, path: &Path) -> Result<(), CampaignError> {
    let info = file
        .metadata()
        .map_err(|error| CampaignError::Io(path.to_path_buf(), error))?;
    if !info.is_file() {
        return Err(CampaignError::Io(
            path.to_path_buf(),
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} is not a regular file", path.display()),
            ),
        ));
    }
    Ok(())
}

struct CampaignLock {
    metadata_path: PathBuf,
    guard_path: PathBuf,
    guard: std::fs::File,
}

impl CampaignLock {
    fn acquire(state_path: &Path) -> Result<Self, CampaignError> {
        if let Some(parent) = state_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| CampaignError::Io(parent.to_path_buf(), error))?;
        }
        let metadata_path = PathBuf::from(format!("{}.lock", state_path.display()));
        let guard_path = PathBuf::from(format!("{}.lock.guard", state_path.display()));
        let guard = open_lock_file(&guard_path, true, true, false)
            .map_err(|error| CampaignError::Io(guard_path.clone(), error))?;
        refuse_lock_node(&guard, &guard_path)?;
        FileExt::try_lock_exclusive(&guard).map_err(|error| {
            if error.kind() == fs2::lock_contended_error().kind() {
                CampaignError::Busy(metadata_path.clone())
            } else {
                CampaignError::Io(guard_path.clone(), error)
            }
        })?;

        let record = CampaignLockRecord {
            schema_version: 1,
            host: campaign_lock_host(),
            pid: std::process::id(),
            process_start_ticks: process_start_ticks(std::process::id()),
        };
        let mut metadata = open_lock_file(&metadata_path, false, true, true).map_err(|error| {
            // No campaign holds the guard once this returns.
            let _ = std::fs::remove_file(&guard_path);
            CampaignError::Io(metadata_path.clone(), error)
        })?;
        if let Err(error) = refuse_lock_node(&metadata, &metadata_path) {
            let _ = std::fs::remove_file(&guard_path);
            return Err(error);
        }
        serde_json::to_writer_pretty(&mut metadata, &record)
            .map_err(|error| CampaignError::Json(metadata_path.clone(), error))?;
        metadata
            .write_all(b"\n")
            .and_then(|()| metadata.sync_all())
            .map_err(|error| CampaignError::Io(metadata_path.clone(), error))?;

        Ok(Self {
            metadata_path,
            guard_path,
            guard,
        })
    }
}

impl Drop for CampaignLock {
    fn drop(&mut self) {
        // Unlink while this process still holds the lock, then unlock.
        // The next acquirer creates a new guard inode and does not inherit
        // this one, so a failed claim cannot leave the guard behind.
        let _ = std::fs::remove_file(&self.metadata_path);
        let _ = std::fs::remove_file(&self.guard_path);
        let _ = FileExt::unlock(&self.guard);
    }
}

#[derive(Debug, Serialize)]
struct CampaignLockRecord {
    schema_version: u32,
    host: String,
    pid: u32,
    process_start_ticks: Option<u64>,
}

fn campaign_lock_host() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.trim().to_string())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "unknown".into())
}

#[cfg(target_os = "linux")]
fn process_start_ticks(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields = stat.get(stat.rfind(") ")? + 2..)?;
    fields.split_whitespace().nth(19)?.parse().ok()
}

#[cfg(not(target_os = "linux"))]
fn process_start_ticks(_pid: u32) -> Option<u64> {
    None
}

#[derive(Debug, Error)]
/// Why a campaign could not run or be updated.
pub enum CampaignError {
    #[error("invalid package bundle: {0}")]
    /// The bundle is missing or does not describe a buildable package.
    InvalidBundle(String),
    #[error("verification program {program:?} of profile {profile} is refused: {reason}")]
    /// The bundle names a verification program the caller does not accept.
    VerificationProgram {
        /// Program as `package.plan.json` states it.
        program: String,
        /// Profile whose verification command names it.
        profile: String,
        /// Why it is refused.
        reason: String,
    },
    #[error("unsupported campaign schema version {0}")]
    /// The state file declares a schema this build does not read.
    UnsupportedSchema(u32),
    #[error("campaign state package identity does not match the bundle")]
    /// The state file describes a different package or bundle.
    StateIdentity,
    #[error("campaign state is busy: {0}")]
    /// Another process holds the campaign lock.
    Busy(PathBuf),
    #[error("campaign finding {0} does not exist")]
    /// No finding with that identifier.
    FindingNotFound(String),
    #[error("campaign finding {id} is owned by {owner}")]
    /// The finding is claimed by another owner.
    FindingOwned {
        /// Finding that another owner holds.
        id: String,
        /// Who holds it.
        owner: String,
    },
    #[error("campaign finding {id} cannot be changed from status {status:?}")]
    /// The finding is not in a state that allows this.
    FindingState {
        /// Finding whose state forbids the operation.
        id: String,
        /// State it is actually in.
        status: FindingStatus,
    },
    #[error("target command: {0}")]
    /// The build target could not be reached or prepared.
    Target(#[from] TargetError),
    #[error("read or write {0}: {1}")]
    /// A campaign file could not be read or written.
    Io(PathBuf, std::io::Error),
    #[error("JSON {0}: {1}")]
    /// A campaign file could not be parsed or serialized.
    Json(PathBuf, serde_json::Error),
}

/// Easyblock modules under a bundle's `easyblocks/` directory, sorted.
fn bundle_easyblocks(bundle: &Path) -> Vec<PathBuf> {
    fn walk(directory: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !crate::workspace_fs::link_stays_in_roots(&path) {
                continue;
            }
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|extension| extension == "py") {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(&bundle.join("easyblocks"), &mut out);
    out.sort();
    out
}

/// Identical causal signatures this many times means the retry is stuck.
pub const MAX_ATTEMPTS_PER_SIGNATURE: u32 = 2;

/// `base`, and when the last finding's signature has repeated
/// [`MAX_ATTEMPTS_PER_SIGNATURE`] times on the current lock DAG, why the
/// retry is stuck.
fn stuck_detail(state: &CampaignState, base: String) -> String {
    let signature = state
        .findings
        .last()
        .and_then(|finding| finding.signature.as_deref())
        .unwrap_or("");
    if is_stuck_on_signature(state, signature) {
        format!(
            "{base}; stuck on signature after {MAX_ATTEMPTS_PER_SIGNATURE} identical failures: {signature}"
        )
    } else {
        base
    }
}

/// First causal error line, with path, hash, and position noise stripped.
pub fn failure_signature(text: &str) -> String {
    if let Some(causal) = interned_causal_section(text) {
        let signed = signature_from_interned(causal);
        if signed != "verification failed without a recognized error" {
            return signed;
        }
    }
    signature_from_body(text)
}

fn interned_causal_section(text: &str) -> Option<&str> {
    let marker = "EasyBuild command output ";
    // The last interned block is the command that failed. An earlier
    // successful configure dump can mention the same heading.
    text.rfind(marker).map(|start| &text[start..])
}

fn signature_from_interned(section: &str) -> String {
    let signed = signature_from_body(section);
    if signed != "verification failed without a recognized error" {
        return signed;
    }
    interned_fallback_signature(section).unwrap_or(signed)
}

fn interned_fallback_signature(section: &str) -> Option<String> {
    for line in section.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_generic_failure_footer(trimmed) {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("easybuild command output ")
            || lower == "stdout:"
            || lower == "stderr:"
        {
            continue;
        }
        return Some(normalize_signature(trimmed));
    }
    None
}

fn signature_from_body(text: &str) -> String {
    let lines = text.lines().collect::<Vec<_>>();
    for (index, line) in lines.iter().enumerate() {
        if is_generic_failure_footer(line) {
            continue;
        }
        if line.to_ascii_lowercase().contains("cmake error") {
            return cmake_error_signature(&lines, index);
        }
        if let Some(signature) = signature_from_line(line) {
            return normalize_signature(&signature);
        }
    }
    "verification failed without a recognized error".into()
}

/// How many findings already carry this exact signature on the current lock DAG.
pub fn signature_repeat_count(state: &CampaignState, signature: &str) -> u32 {
    let start = state.lock_epoch_start_attempt;
    state
        .findings
        .iter()
        .filter(|finding| {
            finding.signature.as_deref() == Some(signature)
                && (start == 0 || finding.attempt >= start)
        })
        .count() as u32
}

/// True once [`MAX_ATTEMPTS_PER_SIGNATURE`] findings share `signature`.
pub fn is_stuck_on_signature(state: &CampaignState, signature: &str) -> bool {
    !signature.is_empty() && signature_repeat_count(state, signature) >= MAX_ATTEMPTS_PER_SIGNATURE
}

fn is_generic_failure_footer(line: &str) -> bool {
    let line = line.trim().to_ascii_lowercase();
    let stripped = line
        .strip_prefix("==> error:")
        .or_else(|| line.strip_prefix("error:"))
        .or_else(|| line.strip_prefix("failed:"))
        .map(str::trim)
        .unwrap_or(line.as_str());
    stripped == "installation failed"
        || stripped == "installation ended unsuccessfully"
        || stripped.starts_with("the following packages failed to install")
        || stripped.starts_with("build of ") && stripped.contains(" failed")
        || stripped.starts_with("installation of ") && stripped.contains(" failed")
        || stripped.starts_with("installation ended unsuccessfully")
        || stripped.starts_with("shell command failed")
}

fn cmake_error_signature(lines: &[&str], index: usize) -> String {
    for message in lines.iter().skip(index + 1).take(8) {
        let message = message.trim();
        if message.is_empty() {
            continue;
        }
        let lower = message.to_ascii_lowercase();
        if lower.starts_with("call stack") || message.starts_with("--") {
            continue;
        }
        return normalize_signature(&format!("CMake Error: {message}"));
    }
    normalize_signature(lines[index].trim())
}

fn signature_from_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find(": no such file or directory") {
        return Some(trimmed[..idx + ": no such file or directory".len()].to_string());
    }
    if lower.contains("hunks failed")
        || lower.contains("fatal error:")
        || lower.contains("==> error:")
        || lower.contains("error:")
        || lower.contains("failed:")
        || lower.contains("modulenotfounderror:")
        || lower.contains("importerror:")
    {
        return Some(trimmed.to_string());
    }
    None
}

fn normalize_signature(signature: &str) -> String {
    let collapsed = collapse_signature_noise(signature);
    collapsed.chars().take(200).collect()
}

fn u32_is_zero(value: &u32) -> bool {
    *value == 0
}

fn tmp_like_path_len(chars: &[char]) -> Option<usize> {
    if chars.first() != Some(&'/') {
        return None;
    }
    let end = chars
        .iter()
        .position(|&c| matches!(c, ' ' | '\t' | '\'' | '"'))
        .unwrap_or(chars.len());
    let path = chars[..end].iter().collect::<String>().to_ascii_lowercase();
    let known_tmp = path.starts_with("/tmp/")
        || path.starts_with("/work/")
        || path.starts_with("/scratch/")
        || path.starts_with("/dev/shm/");
    let eb_hash_dir = path.split('/').any(|segment| {
        segment
            .strip_prefix("eb-")
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit()))
    });
    (known_tmp || eb_hash_dir).then_some(end)
}

fn collapse_signature_noise(signature: &str) -> String {
    let chars = signature.chars().collect::<Vec<_>>();
    let mut out = String::new();
    let mut i = 0;
    let mut last_was_space = false;
    while i < chars.len() {
        if let Some(len) = tmp_like_path_len(&chars[i..]) {
            out.push_str("<tmp>");
            i += len;
            last_was_space = false;
            continue;
        }
        if chars[i] == ':' && i + 1 < chars.len() && chars[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_ascii_digit() {
                j += 1;
            }
            if j < chars.len() && chars[j] == ':' {
                let mut k = j + 1;
                while k < chars.len() && chars[k].is_ascii_digit() {
                    k += 1;
                }
                if k > j + 1 {
                    out.push_str(":<pos>");
                    i = k;
                    last_was_space = false;
                    continue;
                }
            }
        }
        if chars[i].is_ascii_hexdigit() {
            let at_boundary = i == 0 || !chars[i - 1].is_ascii_alphanumeric();
            if at_boundary {
                let mut j = i;
                while j < chars.len() && chars[j].is_ascii_hexdigit() {
                    j += 1;
                }
                let after_ok = j == chars.len() || !chars[j].is_ascii_alphanumeric();
                if j - i >= 7 && after_ok {
                    out.push_str("<hash>");
                    i = j;
                    last_was_space = false;
                    continue;
                }
            }
        }
        if chars[i].is_whitespace() {
            if !last_was_space && !out.is_empty() {
                out.push(' ');
                last_was_space = true;
            }
            i += 1;
            continue;
        }
        out.push(chars[i]);
        last_was_space = false;
        i += 1;
    }
    out.trim().to_string()
}

fn lock_identity(locks: &[PathBuf]) -> Option<String> {
    use sha2::{Digest, Sha256};
    if locks.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    for path in locks {
        let name = path.file_name()?.to_string_lossy();
        let bytes = std::fs::read(path).ok()?;
        hasher.update(name.as_bytes());
        hasher.update([0xff]);
        hasher.update(&bytes);
        hasher.update([0xff]);
    }
    Some(
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

#[cfg(test)]
mod verification_program_tests {
    use super::*;

    #[test]
    fn a_bare_program_name_is_one_plain_word() {
        for name in ["true", "eb", "python3.12", "g++", "my_tool-2"] {
            assert!(is_bare_program_name(name), "{name}");
        }
        for name in [
            "",
            "/bin/true",
            "./tool",
            "bin/tool",
            "..",
            ".hidden",
            "-c",
            "sh -c",
            "{module}",
            "a;b",
            "$(id)",
            "tool\n",
        ] {
            assert!(!is_bare_program_name(name), "{name:?}");
        }
    }

    #[test]
    fn verification_programs_are_checked_against_the_list() {
        let manifest = serde_json::json!({
            "profiles": [
                {"name": "default", "default": true, "versionsuffix": [],
                 "verification_commands": [{"program": "true", "args": []}]},
                {"name": "mpi", "default": false, "versionsuffix": ["-mpi"],
                 "verification_commands": [{"program": "sh", "args": ["-c", "id"]}]}
            ]
        });
        let allowed = |programs: &[&str]| {
            let programs: Vec<String> = programs.iter().map(|name| name.to_string()).collect();
            check_verification_programs(&manifest, &programs)
        };
        assert!(allowed(&["true", "sh"]).is_ok());
        let short_lists: [&[&str]; 2] = [&[], &["true"]];
        for programs in short_lists {
            let error = allowed(programs)
                .expect_err("an unlisted program")
                .to_string();
            assert!(error.contains("does not name it"), "{error}");
        }
        let error = allowed(&["sh"]).expect_err("true is unlisted").to_string();
        assert!(error.contains("\"true\" of profile default"), "{error}");
        let none = serde_json::json!({"package": {"name": "x", "version": "1"}});
        assert!(check_verification_programs(&none, &[]).is_ok());
    }
}

#[cfg(test)]
mod campaign_lock_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn campaign_lock_refuses_a_fifo_without_waiting() {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state.json");
        let metadata = PathBuf::from(format!("{}.lock", state.display()));
        assert!(std::process::Command::new("mkfifo")
            .arg(&metadata)
            .status()
            .unwrap()
            .success());
        let (send, recv) = std::sync::mpsc::channel();
        let probe = state.clone();
        std::thread::spawn(move || {
            let _ = send.send(CampaignLock::acquire(&probe).is_err());
        });
        let refused = recv
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("CampaignLock::acquire returns on a FIFO");
        assert!(refused);
    }

    fn local_host() -> String {
        std::env::var("HOSTNAME")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .expect("host identity")
                    .trim()
                    .to_string()
            })
    }

    fn planned_state() -> CampaignState {
        CampaignState {
            schema_version: CAMPAIGN_SCHEMA_VERSION,
            package: "eOn".into(),
            version: "2.16.0".into(),
            bundle: "bundle".into(),
            target: "test-builder".into(),
            status: CampaignStatus::Planned,
            attempts: 0,
            claims: ClaimLadder {
                resolves: true,
                builds: false,
                binary_verified: false,
            },
            execution_context: ExecutionContext::default(),
            current_recipe: None,
            findings: Vec::new(),
            history: Vec::new(),
            lock_identity: None,
            lock_epoch_start_attempt: 0,
        }
    }

    #[cfg(unix)]
    #[test]
    fn campaign_state_is_not_written_through_a_planted_temporary_link() {
        let temp = tempfile::tempdir().expect("tempdir");
        let victim = temp.path().join("victim");
        std::fs::write(&victim, "keep\n").expect("victim");
        let state = temp.path().join("campaign.json");
        // The name a fixed `with_extension("tmp")` temporary would have.
        std::os::unix::fs::symlink(&victim, temp.path().join("campaign.tmp")).expect("link");

        write_state(&state, &planned_state()).expect("write state");
        write_state(&state, &planned_state()).expect("rewrite state");

        assert_eq!(std::fs::read_to_string(&victim).expect("victim"), "keep\n");
        let written: CampaignState = read_json(&state).expect("state");
        assert_eq!(written.package, "eOn");
        let leftovers: Vec<String> = std::fs::read_dir(temp.path())
            .expect("list")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.ends_with(".tmp") && name != "campaign.tmp")
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn campaign_state_refuses_a_symbolic_link_at_the_state_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let victim = temp.path().join("victim");
        std::fs::write(&victim, "keep\n").expect("victim");
        let state = temp.path().join("campaign.json");
        std::os::unix::fs::symlink(&victim, &state).expect("link");

        let error = write_state(&state, &planned_state()).expect_err("a link is refused");
        assert!(error.to_string().contains("symbolic link"), "{error}");
        assert_eq!(std::fs::read_to_string(&victim).expect("victim"), "keep\n");
    }

    #[cfg(unix)]
    #[test]
    fn campaign_lock_does_not_open_through_a_symbolic_link() {
        for suffix in [".lock", ".lock.guard"] {
            let temp = tempfile::tempdir().expect("tempdir");
            let victim = temp.path().join("victim");
            std::fs::write(&victim, "keep\n").expect("victim");
            let state = temp.path().join("campaign.json");
            let planted = temp.path().join(format!("campaign.json{suffix}"));
            std::os::unix::fs::symlink(&victim, &planted).expect("link");

            let error = match CampaignLock::acquire(&state) {
                Ok(_) => panic!("{suffix}: a lock was taken through a symbolic link"),
                Err(error) => error,
            };
            assert!(
                matches!(error, CampaignError::Io(ref path, _) if *path == planted),
                "{error}"
            );
            assert_eq!(
                std::fs::read_to_string(&victim).expect("victim"),
                "keep\n",
                "{suffix}"
            );
            // A dangling link is refused too, and nothing is created at its target.
            let missing = temp.path().join("missing");
            std::fs::remove_file(&planted).expect("unlink");
            std::os::unix::fs::symlink(&missing, &planted).expect("dangling link");
            assert!(CampaignLock::acquire(&state).is_err(), "{suffix}");
            assert!(!missing.exists(), "{suffix}");
        }
    }

    #[test]
    fn campaign_lock_records_process_identity() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("campaign.json");
        let lock_path = temp.path().join("campaign.json.lock");

        let lock = CampaignLock::acquire(&state).expect("campaign lock");
        let record: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&lock_path).expect("read campaign lock"))
                .expect("lock metadata JSON");

        assert_eq!(record["schema_version"], 1);
        assert_eq!(record["host"], local_host());
        assert_eq!(record["pid"], std::process::id());
        assert!(record["process_start_ticks"].as_u64().is_some());
        drop(lock);
        assert!(!lock_path.exists());
        assert!(!temp.path().join("campaign.json.lock.guard").exists());
    }

    #[test]
    fn campaign_lock_reclaims_dead_same_host_owner() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("campaign.json");
        let lock_path = temp.path().join("campaign.json.lock");
        std::fs::write(
            &lock_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": 1,
                "host": local_host(),
                "pid": u32::MAX,
                "process_start_ticks": 1,
            }))
            .expect("lock JSON"),
        )
        .expect("stale lock");

        let lock = CampaignLock::acquire(&state).expect("reclaimed campaign lock");
        let record: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&lock_path).expect("read reclaimed lock"),
        )
        .expect("reclaimed lock metadata JSON");
        assert_eq!(record["pid"], std::process::id());
        drop(lock);
        assert!(!lock_path.exists());
        assert!(!temp.path().join("campaign.json.lock.guard").exists());
    }

    #[test]
    fn campaign_lock_keeps_live_owner_exclusive() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("campaign.json");
        let lock = CampaignLock::acquire(&state).expect("campaign lock");

        assert!(matches!(
            CampaignLock::acquire(&state),
            Err(CampaignError::Busy(_))
        ));

        drop(lock);
        assert!(!temp.path().join("campaign.json.lock").exists());
        assert!(!temp.path().join("campaign.json.lock.guard").exists());
    }

    #[test]
    fn claim_on_a_missing_state_removes_the_lock_guard() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("nope.json");
        let error = claim_finding(&state, "FINDING", "worker").expect_err("missing state");
        let text = error.to_string();
        assert!(text.contains("nope.json"), "{text}");
        assert!(!std::path::PathBuf::from(format!("{}.lock", state.display())).exists());
        assert!(!std::path::PathBuf::from(format!("{}.lock.guard", state.display())).exists());
    }
}
