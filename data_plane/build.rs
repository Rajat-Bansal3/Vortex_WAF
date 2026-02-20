fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();

    cc::Build::new()
        .cpp(true)
        .file(format!("{}/../accelerator/test.cpp", manifest_dir))
        .compile("test.cpp")
}
