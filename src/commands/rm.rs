use crate::exit::GroveError;
use std::path::Path;

/// Executes `grove rm <branch-or-path> [--force] [--allow-large-rescue] [--skip-special-files]` (§6.2).
pub fn exec(
    _global_repo: Option<&Path>,
    _target: &str,
    _force: bool,
    _allow_large_rescue: bool,
    _skip_special_files: bool,
) -> Result<(), GroveError> {
    Err(GroveError::Operational("not yet implemented".into()))
}
