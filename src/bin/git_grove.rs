fn main() {
    let code = grove::run_exit_code(std::env::args_os());
    std::process::exit(code);
}
