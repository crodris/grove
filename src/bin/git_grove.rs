fn main() {
    // SAFETY: Called immediately at binary entry while the process is still single-threaded.
    unsafe {
        grove::scrub_git_env_for_cli_startup();
    }
    let code = grove::run_exit_code(std::env::args_os());
    std::process::exit(code);
}
