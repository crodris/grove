fn main() {
    grove::scrub_git_env();
    let code = grove::run_exit_code(std::env::args_os());
    std::process::exit(code);
}
