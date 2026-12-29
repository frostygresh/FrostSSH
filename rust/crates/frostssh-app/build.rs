//! Cargo build script for `frostssh-app`.
//!
//! On Windows targets, this script embeds the application icon (`AppIcon.ico`)
//! and a Win32 `VERSIONINFO` resource block into the final `frostssh.exe` binary.
//! It generates a temporary `.rc` resource definition script inside `OUT_DIR`,
//! invokes the Windows SDK Resource Compiler (`rc.exe`) to produce a compiled
//! `.res` object, and passes it directly to the linker via
//! `cargo:rustc-link-arg-bin=frostssh=...`.
//!
//! On non-Windows targets (or if the icon asset or `rc.exe` is unavailable),
//! the script exits cleanly without failing the build.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// Generates and compiles the Windows `.rc`/`.res` resource payload when
/// targeting Windows, then instructs Cargo to link it into the `frostssh` binary.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../../FrostSSH/Assets/AppIcon.ico");

    // Resource compilation via `rc.exe` only applies to Windows executables.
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
    // `fs::canonicalize` returns an extended-length verbatim path (`\\?\C:\...`)
    // on Windows; strip the prefix and escape backslashes for `rc.exe` syntax.
    let icon_str = icon_canonical
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('\\', "\\\\");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("frostssh.rc");
    let res_path = out_dir.join("frostssh.res");

    // Parse Cargo's semver string into the 4-component Win32 `FILEVERSION` /
    // `PRODUCTVERSION` numeric and string formats (`major,minor,patch,0`).
    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "1.0.1".to_string());
    let ver_parts: Vec<u16> = pkg_ver
        .split('.')
        .filter_map(|p| p.parse::<u16>().ok())
        .collect();
    let v_major = ver_parts.first().copied().unwrap_or(1);
    let v_minor = ver_parts.get(1).copied().unwrap_or(0);
    let v_patch = ver_parts.get(2).copied().unwrap_or(0);
    let ver_commas = format!("{v_major},{v_minor},{v_patch},0");
    let ver_dots = format!("{v_major}.{v_minor}.{v_patch}.0");

    // Resource ID `1` is used by Windows Explorer as the primary executable icon.
    // `040904B0` declares US English (`0x0409`) with Unicode (`1200` / `0x04B0`).
    let rc_content = format!(
        r#"1 ICON "{icon_str}"
1 VERSIONINFO
FILEVERSION {ver_commas}
PRODUCTVERSION {ver_commas}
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
            VALUE "FileVersion", "{ver_dots}"
            VALUE "InternalName", "frostssh"
            VALUE "OriginalFilename", "frostssh.exe"
            VALUE "ProductName", "FrostSSH (Rust)"
            VALUE "ProductVersion", "{ver_dots}"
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

    // Invoke the Windows SDK Resource Compiler to emit a linkable `.res` file.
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
        // Link the compiled resource object specifically into the `frostssh` binary target.
        println!("cargo:rustc-link-arg-bin=frostssh={}", res_path.display());
    }
}
