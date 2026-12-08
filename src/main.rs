fn main() {
    let code = grove::run(std::env::args_os());
    std::process::exit(code.as_i32());
}
