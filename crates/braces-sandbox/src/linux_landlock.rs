//! Safe-Rust Linux Landlock confinement helper (`ADR-0003`, zero `unsafe`).

use std::path::PathBuf;

use crate::SandboxError;

/// Declarative allowlist policy applied via Linux Landlock ABI V5 before `exec`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockExecPolicy {
    pub work_dir: PathBuf,
    pub allow_read: Vec<PathBuf>,
}

/// Applies Linux Landlock filesystem restrictions and replaces the current process with `argv`.
///
/// On non-Linux hosts this fails closed with [`SandboxError::KernelSandboxUnavailable`].
#[cfg(target_os = "linux")]
pub fn exec_under_landlock(
    policy: &LandlockExecPolicy,
    argv: &[String],
) -> Result<(), SandboxError> {
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus,
    };

    let Some((program, args)) = argv.split_first() else {
        return Err(SandboxError::EmptyCommand);
    };
    let abi = ABI::V5;
    let rw = AccessFs::from_all(abi);
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(rw)
        .map_err(|e| SandboxError::KernelSandboxUnavailable(format!("landlock ruleset: {e}")))?
        .handle_access(AccessNet::from_all(abi))
        .map_err(|e| SandboxError::KernelSandboxUnavailable(format!("landlock net: {e}")))?
        .create()
        .map_err(|e| SandboxError::KernelSandboxUnavailable(format!("landlock create: {e}")))?;

    ruleset = add_landlock_base_rules(ruleset, policy)?;
    let work_fd = PathFd::new(&policy.work_dir)
        .map_err(|e| SandboxError::KernelSandboxUnavailable(format!("landlock work_dir: {e}")))?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(work_fd, rw))
        .map_err(|e| SandboxError::KernelSandboxUnavailable(format!("landlock work_dir rule: {e}")))?;

    let status = ruleset
        .restrict_self()
        .map_err(|e| SandboxError::KernelSandboxUnavailable(format!("landlock restrict_self: {e}")))?;
    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err(SandboxError::KernelSandboxUnavailable(format!(
            "landlock policy was not fully enforced: {:?}",
            status.ruleset
        )));
    }

    let err = Command::new(program)
        .args(args)
        .current_dir(&policy.work_dir)
        .exec();
    Err(SandboxError::Execution(format!("landlock exec `{program}` failed: {err}")))
}

#[cfg(target_os = "linux")]
fn add_landlock_base_rules(
    mut ruleset: landlock::RulesetCreated,
    policy: &LandlockExecPolicy,
) -> Result<landlock::RulesetCreated, SandboxError> {
    use landlock::{ABI, Access, AccessFs, PathBeneath, PathFd, RulesetCreatedAttr};

    let ro = AccessFs::from_read(ABI::V5);
    let dev_rw = AccessFs::ReadFile | AccessFs::WriteFile;
    let dev_ro = AccessFs::ReadFile;
    for sys_dir in ["/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc"] {
        if let Ok(fd) = PathFd::new(sys_dir) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, ro))
                .map_err(|e| SandboxError::KernelSandboxUnavailable(format!("landlock ro {sys_dir}: {e}")))?;
        }
    }
    for (dev, access) in [
        ("/dev/null", dev_rw),
        ("/dev/zero", dev_rw),
        ("/dev/urandom", dev_ro),
    ] {
        if let Ok(fd) = PathFd::new(dev) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| SandboxError::KernelSandboxUnavailable(format!("landlock dev {dev}: {e}")))?;
        }
    }
    for dir in &policy.allow_read {
        if let Ok(fd) = PathFd::new(dir) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, ro))
                .map_err(|e| SandboxError::KernelSandboxUnavailable(format!("landlock allow_read: {e}")))?;
        }
    }
    Ok(ruleset)
}

/// Non-Linux stub: honestly reports Landlock unavailable (fail-closed).
#[cfg(not(target_os = "linux"))]
pub fn exec_under_landlock(
    _policy: &LandlockExecPolicy,
    argv: &[String],
) -> Result<(), SandboxError> {
    if argv.is_empty() {
        return Err(SandboxError::EmptyCommand);
    }
    Err(SandboxError::KernelSandboxUnavailable(
        "Linux Landlock is only available on Linux kernels".to_string(),
    ))
}
