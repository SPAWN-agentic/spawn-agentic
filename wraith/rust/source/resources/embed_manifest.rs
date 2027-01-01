fn main() {
    use std::env;
    use std::path::PathBuf;
    use std::process::Command;

    let crate_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let resources = crate_dir.join("../../resources");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../resources/embed_manifest.rs");
    println!("cargo:rerun-if-changed=../../resources/wraith.rc");
    println!("cargo:rerun-if-changed=../../resources/wraith.manifest");
    println!("cargo:rerun-if-changed=../../resources/wraith-rust-amber.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest = resources.join("wraith.manifest");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}", manifest.display());
        return;
    }

    let target = env::var("TARGET").expect("TARGET");
    let host = env::var("HOST").expect("HOST");
    let prefix = if target.starts_with("i686") {
        "i686-w64-mingw32"
    } else {
        "x86_64-w64-mingw32"
    };
    let cross = format!("{}-windres", prefix);
    let candidates = if host.contains("windows") {
        vec!["windres".to_string(), cross]
    } else {
        vec![cross]
    };

    let output = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("wraith-manifest.o");
    let format = if target.starts_with("i686") { "pe-i386" } else { "pe-x86-64" };
    for (i, tool) in candidates.iter().enumerate() {
        let result = Command::new(tool)
            .current_dir(&resources)
            .args(["-J", "rc", "-O", "coff", "-F", format, "-i", "wraith.rc", "-o"])
            .arg(&output)
            .status();
        match result {
            Ok(status) if status.success() => {
                println!("cargo:rustc-link-arg-bins={}", output.display());
                return;
            }
            Ok(status) => panic!("{} failed to compile the UAC manifest: {}", tool, status),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && i + 1 < candidates.len() => {}
            Err(e) => panic!("could not run {} to embed the UAC manifest: {}", tool, e),
        }
    }
    panic!("no Windows resource compiler found");
}
