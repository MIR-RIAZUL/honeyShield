use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let arch_dir = match target_arch.as_str() {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => return,
    };

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let dll_src = manifest_dir
        .join("..")
        .join("..")
        .join("third_party")
        .join("wireguard-nt")
        .join("bin")
        .join(arch_dir)
        .join("wireguard.dll");

    println!("cargo:rerun-if-changed={}", dll_src.display());

    if !dll_src.exists() {
        return;
    }

    if let Ok(out_dir) = env::var("OUT_DIR") {
        // OUT_DIR is usually target/<profile>/build/<pkg>/out -> go up 3 levels to target/<profile>
        let out_path = PathBuf::from(out_dir);
        if let Some(target_profile_dir) = out_path.ancestors().nth(3) {
            let dest = target_profile_dir.join("wireguard.dll");
            let _ = fs::copy(&dll_src, &dest);
            let deps_dest = target_profile_dir.join("deps").join("wireguard.dll");
            let _ = fs::copy(&dll_src, &deps_dest);
        }
    }
}
