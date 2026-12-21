# Updates and installers

Gulpsuite checks [GitHub Releases](https://github.com/Aryma-f4/gulpsuite/releases/latest) at startup and from **Help → Check for updates…**. Draft releases are not offered. Before launching an installer, the updater downloads the platform's package and its `.sha256` file and verifies the checksum. An interrupted download or a missing or mismatched checksum stops the update.

Each download is staged in a new `update-*` folder under `gulpsuite-updates` in the system temporary directory. Earlier `update-*` folders are deleted first, so only the latest download is kept. A folder that is still in use, such as one holding a running Windows setup, is removed on a later update.

## How each platform updates

| Installation | Package downloaded | What happens |
|---|---|---|
| macOS | `Gulpsuite-VERSION-macos-<arch>-setup.pkg` (the `.dmg` if no `.pkg` is published) | macOS Installer opens. It upgrades the existing app with bundle ID `net.gulpsuite.app` wherever that app is located. |
| Windows | `Gulpsuite-VERSION-windows-x64-setup.exe` | Setup runs with `--install --yes --prefix <folder of the running copy>`. It renames the running `gulpsuite.exe` to `gulpsuite.exe.old`, writes the new file, and then removes the old one. |
| Linux AppImage | `Gulpsuite-VERSION-x86_64.AppImage` | The new AppImage is fully staged beside the current one and then replaces it. Click **Relaunch Gulpsuite** to start it. |
| Linux `.deb` | `gulpsuite_VERSION_amd64.deb` | The package opens in the desktop's package installer (`xdg-open`). From a terminal, run `sudo apt install ./gulpsuite_VERSION_amd64.deb`. |
| Linux Arch package | `gulpsuite-VERSION-1-x86_64.pkg.tar.gz` | The package opens with `xdg-open`. From a terminal, run `sudo pacman -U gulpsuite-VERSION-1-x86_64.pkg.tar.gz`. |
| Linux `.run` or other installation | `Gulpsuite-VERSION-linux-x64-setup.run` | The setup installer runs with `--yes`. |

Gulpsuite detects a `.deb` or Arch installation from the dpkg or pacman database and an AppImage from the `APPIMAGE` environment variable. If a release has no package of the detected type, the updater uses the `.run` installer and then the AppImage.

## macOS notes

- Each `.pkg` installs only on its own architecture: `arm64` on Apple silicon and `x64` on Intel.
- macOS Installer upgrades an existing app in place, including a copy in `~/Applications`. Because Installer runs as root, the upgraded app is owned by `root`. To copy files into that app later, change the owner first:

  ```bash
  sudo chown -R "$USER" "$HOME/Applications/Gulpsuite.app"
  ```

- Packages are development-signed and not notarized. Gatekeeper blocks the first launch until you allow it in **System Settings → Privacy & Security**.

## Windows notes

- Setup runs `tar.exe`, `reg.exe`, and `wscript.exe` from `%SystemRoot%\System32`, not from `PATH`.
- **Apps & features** uninstalls with `"<folder>\Uninstall.exe" --uninstall --prefix "<folder>"`. It removes the desktop and Start menu shortcuts that start that copy, and keeps those of another installation.

## Linux notes

- Files in the `.run` installer and the Arch package are owned by `root:root`.
- The `.deb` package requires Ubuntu 24.04 or later, or Debian 13 or later.

## Known limitations

- On Ubuntu 24.04, the bundled Chromium may fail to start because of AppArmor restrictions on unprivileged user namespaces. This has not been tested on a Linux machine.
- Windows uninstall leaves the installation folder with `Uninstall.exe` in it, because a running program cannot delete itself.
- Windows shortcuts can fail when the user name contains non-ASCII characters.
- `install.sh` installs a fresh copy; it does not upgrade an existing installation.

## Releasing

Push a tag that matches `version` in `engine/Cargo.toml`, for example `v0.2.7` for version `0.2.7`. The release workflow:

1. Fails if the tag and `Cargo.toml` version differ.
2. Builds the macOS arm64, macOS x64, Windows x64, and Linux x64 installers and their `.sha256` files.
3. Uploads them to a draft release.
4. Publishes the release and marks it as latest after all four builds succeed.

A failed build leaves the release as a draft, so the updater never offers an incomplete release.
