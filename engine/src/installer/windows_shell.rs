//! Start menu and desktop shortcuts, and the "Installed apps" registry entry, through the Windows
//! API. Setup used to run a temporary script and `reg.exe` for these, which is what malware
//! droppers do, so virus scanners rated the setup as suspicious.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use windows::core::{Interface, Result, GUID, HSTRING};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IPersistFile,
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, STGM_READ,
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

/// The Start menu folder that setup creates.
fn menu_folder() -> Result<PathBuf> {
    known_folder(&FOLDERID_Programs).map(|dir| dir.join("Gulpsuite"))
}

/// Where the shortcuts go: the Start menu's Gulpsuite folder and the desktop.
pub(super) fn shortcut_paths() -> Vec<PathBuf> {
    [menu_folder(), known_folder(&FOLDERID_Desktop)]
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

/// The program a shortcut starts, as the shortcut names it.
fn shortcut_target(link: &Path) -> Result<PathBuf> {
    with_com(|| unsafe {
        let shell_link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        shell_link.cast::<IPersistFile>()?.Load(&HSTRING::from(link), STGM_READ)?;
        let mut path = [0u16; 1024];
        shell_link.GetPath(&mut path, std::ptr::null_mut(), 0)?;
        let end = path.iter().position(|c| *c == 0).unwrap_or(path.len());
        Ok(PathBuf::from(OsString::from_wide(&path[..end])))
    })
}

/// Whether two paths name the same program, in whatever case, slashes or short names they are
/// written. A program that is already gone is compared by its folder, or by its text alone.
fn same_program(a: &Path, b: &Path) -> bool {
    let key = |path: &Path| {
        let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let resolved = full.canonicalize().ok().or_else(|| {
            let folder = full.parent()?.canonicalize().ok()?;
            Some(folder.join(full.file_name()?))
        });
        resolved.unwrap_or(full).to_string_lossy().to_lowercase()
    };
    key(a) == key(b)
}

/// Removes the shortcuts that start `target`, and the Start menu folder once it is empty.
/// Another installation's shortcuts stay.
pub(super) fn remove_shortcuts(target: &Path) {
    remove_shortcuts_at(&shortcut_paths(), menu_folder().ok().as_deref(), target);
}

fn remove_shortcuts_at(links: &[PathBuf], menu_folder: Option<&Path>, target: &Path) {
    for link in links {
        // One that cannot be read is not known to be ours.
        if shortcut_target(link).is_ok_and(|starts| same_program(&starts, target)) {
            let _ = std::fs::remove_file(link);
        }
    }
    if let Some(folder) = menu_folder {
        // Fails, as it should, while anything is left in the folder.
        let _ = std::fs::remove_dir(folder);
    }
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

    /// A Start menu folder, a desktop and two installations, removed when the test ends.
    struct Shell {
        root: PathBuf,
        menu: PathBuf,
        links: [PathBuf; 2],
        app: PathBuf,
        other: PathBuf,
    }

    impl Shell {
        fn new(tag: &str) -> Shell {
            let root =
                std::env::temp_dir().join(format!("gulp uninstall é {tag} {}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let menu = root.join("Programs").join("Gulpsuite");
            let desktop = root.join("Desktop");
            let app = root.join("Gulp Suite").join("gulpsuite.exe");
            let other = root.join("Gulp Suite 2").join("gulpsuite.exe");
            std::fs::create_dir_all(&desktop).unwrap();
            for exe in [&app, &other] {
                std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
                std::fs::write(exe, b"app").unwrap();
            }
            let links = [menu.join("Gulpsuite.lnk"), desktop.join("Gulpsuite.lnk")];
            Shell { root, menu, links, app, other }
        }

        fn link(&self, link: &Path, target: &Path) {
            let folder = target.parent().unwrap();
            let shortcut = Shortcut { target, folder, icon: target, description: "Gulpsuite" };
            create_shortcut(link, &shortcut).unwrap();
        }

        fn uninstall(&self, target: &Path) {
            remove_shortcuts_at(&self.links, Some(&self.menu), target);
        }
    }

    impl Drop for Shell {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn uninstalling_removes_its_shortcuts_and_the_empty_start_menu_folder() {
        let shell = Shell::new("own");
        shell.links.iter().for_each(|link| shell.link(link, &shell.app));
        shell.uninstall(&shell.app);
        assert!(shell.links.iter().all(|link| !link.exists()));
        assert!(!shell.menu.exists(), "the empty Start menu folder goes too");
        assert!(shell.root.join("Desktop").is_dir(), "the desktop stays, even when empty");
    }

    #[test]
    fn uninstalling_keeps_the_shortcuts_of_another_installation() {
        let shell = Shell::new("other");
        shell.link(&shell.links[0], &shell.other);
        shell.link(&shell.links[1], &shell.app);
        shell.uninstall(&shell.app);
        assert!(shell.links[0].is_file(), "the other installation's shortcut was removed");
        assert!(!shell.links[1].exists());
    }

    #[test]
    fn uninstalling_keeps_a_start_menu_folder_with_something_else_in_it() {
        let shell = Shell::new("folder");
        shell.links.iter().for_each(|link| shell.link(link, &shell.app));
        std::fs::write(shell.menu.join("Notes.txt"), b"mine").unwrap();
        shell.uninstall(&shell.app);
        assert!(!shell.links[0].exists());
        assert!(shell.menu.join("Notes.txt").is_file());
    }

    #[test]
    fn a_shortcut_is_recognised_however_its_folder_is_written() {
        let shell = Shell::new("spelling");
        shell.links.iter().for_each(|link| shell.link(link, &shell.app));
        let typed = shell.app.to_string_lossy().replace('\\', "/").to_uppercase();
        shell.uninstall(Path::new(&typed));
        assert!(shell.links.iter().all(|link| !link.exists()), "{typed}");
    }

    #[test]
    fn shortcuts_go_even_when_the_app_was_already_deleted_by_hand() {
        let shell = Shell::new("gone");
        shell.links.iter().for_each(|link| shell.link(link, &shell.app));
        std::fs::remove_dir_all(shell.app.parent().unwrap()).unwrap();
        shell.uninstall(&shell.app);
        assert!(shell.links.iter().all(|link| !link.exists()));
    }

    #[test]
    fn a_file_that_is_no_shortcut_is_kept() {
        let shell = Shell::new("broken");
        std::fs::write(&shell.links[1], b"not a shortcut").unwrap();
        shell.uninstall(&shell.app);
        assert!(shell.links[1].is_file());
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
