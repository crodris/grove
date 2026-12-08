use crate::exit::GroveError;

/// Bundled deterministic Grove v2 agent skill instructions (§6.1).
pub const BUNDLED_SKILL_MD: &str = include_str!("../../assets/SKILL.md");

/// Executes `grove skill` (§6.2), printing the bundled `SKILL.md` to stdout.
pub fn exec() -> Result<(), GroveError> {
    print!("{BUNDLED_SKILL_MD}");
    Ok(())
}
