use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

fn main() {
    const ICON: &str = "../src-tauri/icons/icon.ico";
    println!("cargo:rerun-if-env-changed=TM_NSIS_PAYLOAD");
    println!("cargo:rerun-if-changed={ICON}");
    println!("cargo:rerun-if-changed=setup.manifest");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let dest = out.join("payload.bin");
    let hash = match env::var_os("TM_NSIS_PAYLOAD") {
        Some(path) => {
            let source = PathBuf::from(path)
                .canonicalize()
                .expect("missing TM_NSIS_PAYLOAD");
            println!("cargo:rerun-if-changed={}", source.display());
            let bytes = fs::read(source).expect("read NSIS package");
            assert!(!bytes.is_empty(), "empty NSIS package");
            fs::write(&dest, &bytes).expect("embed NSIS package");
            format!("{:x}", Sha256::digest(&bytes))
        }
        None => {
            fs::write(&dest, []).expect("write empty payload");
            String::new()
        }
    };
    fs::write(
        out.join("payload.rs"),
        format!(
            "pub const HAS_PAYLOAD: bool = {};\nconst PAYLOAD_SHA256: &str = {hash:?};\n",
            !hash.is_empty()
        ),
    )
    .expect("write payload metadata");

    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
    }
    let version = env::var("CARGO_PKG_VERSION").unwrap();
    tauri_winres::WindowsResource::new()
        .set_icon(ICON)
        .set_manifest_file("setup.manifest")
        .set("ProductName", "TailnetMount")
        .set("FileDescription", "TailnetMount Setup")
        .set("CompanyName", "shrimpdev")
        .set("LegalCopyright", "Copyright © 2026 shrimpdev")
        .set("OriginalFilename", "tailnet-mount-setup.exe")
        .set("ProductVersion", &version)
        .set("FileVersion", &version)
        .compile()
        .expect("embed setup resources");
}
