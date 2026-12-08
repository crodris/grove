use crate::exit::GroveError;
use std::path::Path;

/// Executes `grove sync [--dry-run] [--fetch|--no-fetch] [--background] [--now] [--no-orphans] [--include-manual] [--stale-empty-hours <N>] [--orphan-idle-hours <N>]` (§6.2).
#[allow(clippy::too_many_arguments)]
pub fn exec(
    _global_repo: Option<&Path>,
    _dry_run: bool,
    _fetch: Option<bool>,
    _background: bool,
    _now: bool,
    _no_orphans: bool,
    _include_manual: bool,
    _stale_empty_hours: Option<u64>,
    _orphan_idle_hours: Option<u64>,
) -> Result<(), GroveError> {
    Err(GroveError::Operational("not yet implemented".into()))
}
