//! Start menu and desktop shortcuts, and the "Installed apps" registry entry, through the Windows
//! API. Setup used to run a temporary script and `reg.exe` for these, which is what malware
//! droppers do, so virus scanners rated the setup as suspicious.

use std::path::{Path, PathBuf};

use windows::core::{Interface, Result, GUID, HSTRING};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IPersistFile,
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Registry::{
    RegDeleteTreeW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_DWORD, REG_SZ,
};
use windows::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Programs, IShellLinkW, SHGetKnownFolderPath, ShellLink,
    KF_FLAG_DEFAULT,
};

pub(super) struct Shortcut<'a> {
    pub target: &'a Path,
    pub folder: &'a Path,
    pub icon: &'a Path,
    pub description: &'a str,
}

/// Runs `work` on a thread of its own with COM started, whatever the caller's thread uses.
fn with_com<T: Send>(work: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()? };
            let result = work();
            unsafe { CoUninitialize() };
            result
        });
        worker.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

fn known_folder(id: &GUID) -> Result<PathBuf> {
    unsafe {
        let path = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None)?;
        let text = path.to_string();
        CoTaskMemFree(Some(path.0 as *const _));
        Ok(PathBuf::from(text?))
    }
}

/// Where the shortcuts go: the Start menu's Gulpsuite folder and the desktop.
pub(super) fn shortcut_paths() -> Vec<PathBuf> {
    [
        known_folder(&FOLDERID_Programs).map(|dir| dir.join("Gulpsuite")),
        known_folder(&FOLDERID_Desktop),
    ]
    .into_iter()
    .flatten()
    .map(|dir| dir.join("Gulpsuite.lnk"))
    .collect()
}

pub(super) fn create_shortcut(link: &Path, shortcut: &Shortcut) -> Result<()> {
    if let Some(dir) = link.parent() {
        std::fs::create_dir_all(dir)?;
    }
    with_com(|| unsafe {
        let shell_link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        shell_link.SetPath(&HSTRING::from(shortcut.target))?;
        shell_link.SetWorkingDirectory(&HSTRING::from(shortcut.folder))?;
        shell_link.SetIconLocation(&HSTRING::from(shortcut.icon), 0)?;
        shell_link.SetDescription(&HSTRING::from(shortcut.description))?;
        shell_link.cast::<IPersistFile>()?.Save(&HSTRING::from(link), true)
    })
}

/// Sets a text value under `key` of the current user, creating the key if needed.
pub(super) fn set_text(key: &str, name: &str, value: &str) -> Result<()> {
    let wide: Vec<u16> = value.encode_utf16().chain([0]).collect();
    unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            &HSTRING::from(key),
            &HSTRING::from(name),
            REG_SZ.0,
            Some(wide.as_ptr().cast()),
            (wide.len() * 2) as u32,
        )
        .ok()
    }
}

/// Sets a number under `key` of the current user, creating the key if needed.
pub(super) fn set_number(key: &str, name: &str, value: u32) -> Result<()> {
    unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            &HSTRING::from(key),
            &HSTRING::from(name),
            REG_DWORD.0,
            Some((&raw const value).cast()),
            4,
        )
        .ok()
    }
}

/// Deletes `key` of the current user with everything in it.
pub(super) fn delete_key(key: &str) -> Result<()> {
    if key.is_empty() {
        // An empty name would mean every key of the user.
        return Ok(());
    }
    unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &HSTRING::from(key)).ok() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::Com::STGM_READ;
    use windows::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_DWORD, RRF_RT_REG_SZ};

    #[test]
    fn a_shortcut_starts_the_app_from_its_folder() {
        let dir = std::env::temp_dir().join(format!("gulp shortcut é {}", std::process::id()));
        let link = dir.join("Start Menu").join("Gulpsuite.lnk");
        let target = dir.join("gulpsuite.exe");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&target, b"app").unwrap();
        let shortcut = Shortcut {
            target: &target,
            folder: &dir,
            icon: &target,
            description: "Gulpsuite by Aryma-f4",
        };
        create_shortcut(&link, &shortcut).unwrap();

        let (path, folder, description) = with_com(|| unsafe {
            let read: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            read.cast::<IPersistFile>()?.Load(&HSTRING::from(link.as_path()), STGM_READ)?;
            let text = |buffer: &[u16]| {
                let end = buffer.iter().position(|c| *c == 0).unwrap();
                String::from_utf16(&buffer[..end]).unwrap()
            };
            let mut buffer = [0u16; 1024];
            read.GetPath(&mut buffer, std::ptr::null_mut(), 0)?;
            let path = text(&buffer);
            read.GetWorkingDirectory(&mut buffer)?;
            let folder = text(&buffer);
            read.GetDescription(&mut buffer)?;
            Ok((path, folder, text(&buffer)))
        })
        .unwrap();
        assert!(path.ends_with(r"\gulpsuite.exe"), "{path}");
        assert_eq!(PathBuf::from(folder), dir);
        assert_eq!(description, "Gulpsuite by Aryma-f4");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn registry_values_are_written_and_removed_with_their_key() {
        let key = format!(r"Software\GulpsuiteTest\{}", std::process::id());
        let read_text = || unsafe {
            let mut buffer = [0u16; 256];
            let mut size = 512u32;
            let status = RegGetValueW(
                HKEY_CURRENT_USER,
                &HSTRING::from(key.as_str()),
                &HSTRING::from("UninstallString"),
                RRF_RT_REG_SZ,
                None,
                Some(buffer.as_mut_ptr().cast()),
                Some(&mut size),
            );
            status.ok().ok().map(|()| String::from_utf16_lossy(&buffer[..size as usize / 2 - 1]))
        };
        let value = r#""C:\Users\é\Gulp suite\Uninstall.exe" --uninstall"#;
        set_text(&key, "UninstallString", value).unwrap();
        set_number(&key, "NoModify", 1).unwrap();
        assert_eq!(read_text().as_deref(), Some(value));
        let mut number = 0u32;
        let mut size = 4u32;
        unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                &HSTRING::from(key.as_str()),
                &HSTRING::from("NoModify"),
                RRF_RT_REG_DWORD,
                None,
                Some((&raw mut number).cast()),
                Some(&mut size),
            )
            .ok()
            .unwrap();
        }
        assert_eq!(number, 1);
        delete_key(&key).unwrap();
        assert_eq!(read_text(), None);
        let _ = delete_key(r"Software\GulpsuiteTest");
    }

    #[test]
    fn the_shortcuts_go_to_the_start_menu_and_the_desktop() {
        let paths = shortcut_paths();
        assert_eq!(paths.len(), 2);
        assert!(paths[0].ends_with(r"Gulpsuite\Gulpsuite.lnk"), "{paths:?}");
        assert!(paths.iter().all(|path| path.is_absolute()));
    }
}
