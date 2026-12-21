use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../packaging/windows/gulpsuite.ico");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_path = manifest_dir.join("../packaging/windows/gulpsuite.ico");
    if !ico_path.is_file() {
        return;
    }

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let rc_path = out_dir.join("gulpsuite.rc");
    let obj_path = out_dir.join("gulpsuite_icon.o");
    let ico_escaped = ico_path.to_string_lossy().replace('\\', "\\\\");
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let rc_content = format!("1 ICON \"{ico_escaped}\"\n{}", version_info(&version));
    if std::fs::write(&rc_path, rc_content).is_err() {
        return;
    }

    for tool in ["x86_64-w64-mingw32-windres", "windres"] {
        if let Ok(status) = Command::new(tool)
            .args([
                rc_path.to_str().unwrap_or_default(),
                "-O",
                "coff",
                "-o",
                obj_path.to_str().unwrap_or_default(),
            ])
            .status()
        {
            if status.success() && obj_path.is_file() {
                println!("cargo:rustc-link-arg={}", obj_path.display());
                return;
            }
        }
    }
    println!("cargo:warning=no working windres: the Windows programs get no icon or version details");
}

/// What Windows shows under Properties > Details, and what virus scanners look for to tell who
/// made a program. `gulpsuite-setup.exe` installs itself as the app, so one text fits both.
fn version_info(version: &str) -> String {
    let core = version.split(['-', '+']).next().unwrap_or(version);
    let mut parts = core.split('.').map(|part| part.parse::<u16>().unwrap_or(0));
    let mut next = || parts.next().unwrap_or(0);
    let numbers = format!("{},{},{},0", next(), next(), next());
    format!(
        r#"1 VERSIONINFO
FILEVERSION {numbers}
PRODUCTVERSION {numbers}
FILEFLAGSMASK 0x3f
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Aryma-f4"
      VALUE "FileDescription", "Gulpsuite web security testing suite"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "gulpsuite"
      VALUE "LegalCopyright", "Copyright (c) Aryma-f4. MIT License."
      VALUE "ProductName", "Gulpsuite"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    )
}
