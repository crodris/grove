use crate::exit::GroveError;
use std::path::Path;

/// Executes `grove ls [--all] [--json] [--pr] [--size]` (§6.2).
pub fn exec(
    _global_repo: Option<&Path>,
    _all: bool,
    _json: bool,
    _pr: bool,
    _size: bool,
) -> Result<(), GroveError> {
    Err(GroveError::Operational("not yet implemented".into()))
}
