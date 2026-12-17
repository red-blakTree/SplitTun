use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=wrapper.h");
    println!("cargo:rerun-if-changed=src/shim.c");

    let library = pkg_config::Config::new()
        .probe("openconnect")
        .expect("libopenconnect development files (openconnect.pc) not found");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));

    let mut bindgen = bindgen::Builder::default()
        .header("wrapper.h")
        .allowlist_function("openconnect_.*")
        .allowlist_type("oc_.*")
        .allowlist_type("openconnect_.*")
        .allowlist_var("OC_.*")
        .allowlist_var("PRG_.*")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()));
    for include in &library.include_paths {
        bindgen = bindgen.clang_arg(format!("-I{}", include.display()));
    }
    bindgen
        .generate()
        .expect("failed to generate libopenconnect bindings")
        .write_to_file(out_dir.join("bindings.rs"))
        .expect("failed to write libopenconnect bindings");

    let mut shim = cc::Build::new();
    shim.file("src/shim.c");
    for include in &library.include_paths {
        shim.include(include);
    }
    shim.compile("splitun_oc_shim");
}
