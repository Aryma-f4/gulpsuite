# Gulpsuite Native Packaging & Setup Installers

Gulpsuite ships with a pinned, SHA-256-verified official Chromium build so clicking **Open browser** in the Proxy tab or top toolbar launches an isolated browser pre-routed through Gulpsuite's local proxy and session CA SPKI pin.

### Browser certificate warning and Windows Application Control

Chromium marks `--ignore-certificate-errors-spki-list` as a security-sensitive command-line flag, so its warning banner is expected while Gulpsuite uses the session CA pin for HTTPS interception. Do not replace it with the broader `--ignore-certificate-errors` flag or merely hide the banner. To launch without this flag, explicitly trust **this session's** Gulpsuite CA in your operating system, then select **Proxy settings → CA certificate → I have trusted this session's CA in my OS certificate store**. Gulpsuite closes its existing browser session and uses the OS trust store on the next launch. Installing a CA in an OS trust store affects other applications too; do this only on a testing machine you control. The CA changes when regenerated and on a fresh Gulpsuite session, so re-trust the new CA before selecting this option again.

If Windows Application Control blocks the bundled Chromium executable (for example OS error 4551), Gulpsuite now tries installed Chrome, Chromium, Brave, or Edge with its isolated profile and local proxy. It does **not** turn off Application Control or add an allow rule. If all browsers are blocked, ask the device administrator to allow the browser under the organization's policy; check Windows CodeIntegrity/Operational events 3077 and 3089 for the blocked file and signing details. Runtime behavior still needs validation on the affected Windows device.

## Quick Auto-Install (macOS, Linux, Windows)

- **macOS / Linux**:
  ```sh
  ./install.sh --yes
  ```
- **Windows (Command Prompt / PowerShell)**:
  ```bat
  install.bat --yes
  ```

## Building Native Setup Installer Packages (`dist/`)

1. Stage the pinned Chromium archive from `packaging/chromium-lock.json` and render third-party credits. Staging keeps only Chromium's English language files (`locales/en-US.pak`, `en.lproj`); Chromium falls back to English on any system language:
   ```sh
   python3 packaging/chromium.py stage --platform macos-arm64 --destination .build/browser-stage
   python3 packaging/chromium.py credits --platform macos-arm64 --destination .build/browser-stage
   ```
2. Build the program with the `dist` profile (link-time optimisation; smaller than `--release`, slower to build), then the native setup installers:
   ```sh
   cargo build --locked --profile dist --manifest-path engine/Cargo.toml --bin gulpsuite --bin gulpsuite-setup
   python3 packaging/package.py --platform macos-arm64 --binary engine/target/dist/gulpsuite --stage .build/browser-stage --output dist --development
   ```
   The `.dmg` is LZMA-compressed (`ULMO`): smallest, but slow to run from while mounted (about 2 minutes to the first Chromium start, against 4 seconds to copy to Applications). The Linux `.run` and `.deb` use xz. The `.run` setup needs `xz` on the target system (`xz-utils` on Debian/Ubuntu).

### Produced Setup Installers by Platform

- **macOS (`macos-arm64`, `macos-x64`)**:
  - `dist/Gulpsuite-VERSION-macos-arm64-setup.pkg` — Native macOS `Installer.app` GUI Setup Wizard (Welcome → Destination → Install → Summary). Each package installs only on its own architecture (`arm64` or `x86_64`). Installer upgrades an existing app with bundle ID `net.gulpsuite.app` wherever it is located.
  - `dist/Gulpsuite-VERSION-macos-arm64.dmg` — Drag-and-drop Disk Image with `Gulpsuite.app` and `/Applications` link.
- **Linux (`linux-x64`)**:
  - `dist/Gulpsuite-VERSION-linux-x64-setup.run` — Self-extracting Linux Setup Wizard (GUI via `zenity` or terminal wizard; supports `--prefix`, `--yes`, `--uninstall`).
  - `dist/gulpsuite_VERSION_amd64.deb` — Debian/Ubuntu package installing `/opt/gulpsuite`, `/usr/bin/gulpsuite`, and `/usr/share/applications/gulpsuite.desktop`. Requires Ubuntu 24.04 or later, or Debian 13 or later.
  - `dist/gulpsuite-VERSION-1-x86_64.pkg.tar.gz` — Arch/CachyOS package for `pacman -U`.
  - `dist/Gulpsuite-VERSION-x86_64.AppImage` — Portable AppImage.
  - Files in the `.run` installer and the Arch package are recorded as owned by `root:root`, so a root installation does not leave files owned by the build user's uid.
- **Windows (`windows-x64`)**:
  - `dist/Gulpsuite-VERSION-windows-x64-setup.exe` — Self-extracting Gulpsuite Setup Wizard (`gulpsuite-setup.exe` with the Chromium zip appended), creating Start Menu and Desktop shortcuts and `Uninstall.exe`. Supports `--install --yes --prefix <folder>`; the in-app updater uses these options to install over the running copy. If `gulpsuite-setup.exe` is not available, the build falls back to an NSIS installer (`makensis`).

Every installer is published with a `.sha256` file. For how each platform updates and the release workflow, see [Updates and installers](../docs/updates-and-installers.md).
