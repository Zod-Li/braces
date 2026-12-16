//! Compile-time embedded canonical agent workflow skills for standalone single-binary provisioning.

/// Single embedded `SKILL.md` document bundled into the `braces` binary.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EmbeddedSkill {
    pub name: &'static str,
    pub content: &'static str,
}

macro_rules! skill_entry {
    ($name:literal) => {
        EmbeddedSkill {
            name: $name,
            content: include_str!(concat!("../../../skills/", $name, "/SKILL.md")),
        }
    };
}

/// Complete registry of built-in workflow skills synced into workspace agent directories.
pub(crate) const BUILTIN_SKILLS: &[EmbeddedSkill] = &[
    skill_entry!("blind-tdd"),
    skill_entry!("code-review"),
    skill_entry!("retro-learn"),
    skill_entry!("tla-model-check"),
    skill_entry!("zen-architecture"),
];
