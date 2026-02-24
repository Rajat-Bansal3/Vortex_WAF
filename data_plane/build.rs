fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();

    cc::Build::new()
        .cpp(true)
        .file(format!("{}/../accelerator/scanner.cpp", manifest_dir))
        .flag("-O3")
        .flag("-march=haswell")
        .compile("scanner.cpp")
}
