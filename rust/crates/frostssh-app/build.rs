use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../../FrostSSH/Assets/AppIcon.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon_path = manifest_dir
        .join("..")
        .join("..")
        .join("..")
        .join("FrostSSH")
        .join("Assets")
        .join("AppIcon.ico");

    let Ok(icon_canonical) = fs::canonicalize(&icon_path) else {
        return;
    };
    let icon_str = icon_canonical
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('\\', "\\\\");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("frostssh.rc");
    let res_path = out_dir.join("frostssh.res");

    let rc_content = format!(
        r#"1 ICON "{icon_str}"
1 VERSIONINFO
FILEVERSION 1,0,0,0
PRODUCTVERSION 1,0,0,0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "Brian Frost"
            VALUE "FileDescription", "FrostSSH — Native Rust SSH Client, Encrypted Vault, SCP GUI & Tunnel Manager"
            VALUE "FileVersion", "1.0.0.0"
            VALUE "InternalName", "frostssh"
            VALUE "OriginalFilename", "frostssh.exe"
            VALUE "ProductName", "FrostSSH (Rust)"
            VALUE "ProductVersion", "1.0.0.0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    );

    if fs::write(&rc_path, rc_content).is_err() {
        return;
    }

    let status = Command::new("rc.exe")
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status();

    if let Ok(st) = status
        && st.success()
        && res_path.exists()
    {
        println!("cargo:rustc-link-arg-bin=frostssh={}", res_path.display());
    }
}
