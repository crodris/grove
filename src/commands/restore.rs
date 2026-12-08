use crate::exit::GroveError;
use std::path::Path;

/// Executes `grove restore [branch] [--repo-id <id>] [--all-repos] [--apply <snapshot-id>] [--path <dir>] [--branch <name>] [--in-place] [--force] [--overwrite] [--with-nested] [--recover-quarantine [<id>] --rollback|--finish] [--prune-older-than <Nd>]` (§6.2).
#[allow(clippy::too_many_arguments)]
pub fn exec(
    _global_repo: Option<&Path>,
    _branch_filter: Option<&str>,
    _repo_id: Option<&str>,
    _all_repos: bool,
    _apply: Option<&str>,
    _path: Option<&Path>,
    _target_branch: Option<&str>,
    _in_place: bool,
    _force: bool,
    _overwrite: bool,
    _with_nested: bool,
    _recover_quarantine: Option<Option<&str>>,
    _rollback: bool,
    _finish: bool,
    _prune_older_than: Option<&str>,
) -> Result<(), GroveError> {
    Err(GroveError::Operational("not yet implemented".into()))
}
