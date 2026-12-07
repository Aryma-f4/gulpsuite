import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest


class PackageTests(unittest.TestCase):
    def module(self):
        path = Path(__file__).resolve().parents[1] / 'package.py'
        self.assertTrue(path.exists(), 'Installer assembly is not implemented')
        spec = importlib.util.spec_from_file_location('gulp_package', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def fixture(self, root):
        stage = root / 'stage with spaces'
        browser = stage / 'resources/chromium'
        browser.mkdir(parents=True)
        (browser / 'chrome').write_bytes(b'fixture')
        (browser / 'LICENSE').write_text('notice')
        (browser / 'THIRD-PARTY-CREDITS.html').write_text('<html><title>Credits</title>' + 'Redistribution notice. ' * 1000 + '</html>')
        entry = {'platform': 'linux-x64', 'revision': '123', 'sha256': 'a' * 64,
                 'url': 'https://storage.googleapis.com/chromium-browser-snapshots/Linux_x64/123/chrome-linux.zip',
                 'executable': 'chrome', 'notices': ['LICENSE']}
        (stage / 'resources/chromium-manifest.json').write_text(json.dumps(entry))
        binary = root / 'gulpsuite'
        binary.write_bytes(b'fixture')
        return stage, binary

    def test_archives_installed_as_root_record_root_not_the_build_user(self):
        # The .run installer and the Arch package are extracted by root; any file owned by the CI
        # runner's uid (often a real second user on the target machine) could be swapped by them.
        module = self.module()
        import tarfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            item = root / 'gulpsuite'
            item.write_bytes(b'binary')
            archive_path = root / 'out.tar.gz'
            with tarfile.open(archive_path, 'w:gz') as archive:
                archive.add(item, arcname='gulpsuite', filter=module.root_owned)
            with tarfile.open(archive_path) as archive:
                info = archive.getmember('gulpsuite')
            self.assertEqual((info.uid, info.gid, info.uname, info.gname), (0, 0, 'root', 'root'))

    def test_each_macos_pkg_only_installs_on_its_own_architecture(self):
        module = self.module()
        self.assertEqual(module.macos_host_architecture('Gulpsuite-0.2.7-macos-arm64-setup.pkg'), 'arm64')
        self.assertEqual(module.macos_host_architecture('Gulpsuite-0.2.7-macos-x64-setup.pkg'), 'x86_64')
        with self.assertRaises(ValueError):
            module.macos_host_architecture('Gulpsuite-0.2.7-linux-x64-setup.run')

    def test_linux_layout_copies_browser_notices_and_desktop_entry(self):
        module = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage, binary = self.fixture(root)
            package_root = root / 'output'
            module.assemble_layout('linux-x64', binary, stage, package_root, '0.2.0')
            self.assertTrue((package_root / 'opt/gulpsuite/resources/chromium/chrome').is_file())
            self.assertTrue((package_root / 'opt/gulpsuite/resources/chromium/LICENSE').is_file())
            self.assertTrue((package_root / 'usr/share/applications/gulpsuite.desktop').is_file())
            self.assertTrue((package_root / 'usr/bin/gulpsuite').is_symlink())

    def test_mismatched_browser_or_missing_credits_refuses_package(self):
        module = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage, binary = self.fixture(root)
            with self.assertRaisesRegex(ValueError, 'platform'):
                module.assemble_layout('windows-x64', binary, stage, root / 'output', '0.2.0')
            (stage / 'resources/chromium/THIRD-PARTY-CREDITS.html').unlink()
            with self.assertRaisesRegex(ValueError, 'credits'):
                module.assemble_layout('linux-x64', binary, stage, root / 'output', '0.2.0')
            self.assertFalse((root / 'output').exists())

    def test_existing_output_is_preserved(self):
        module = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage, binary = self.fixture(root)
            output = root / 'output'
            output.mkdir()
            (output / 'keep').write_text('user data')
            with self.assertRaisesRegex(ValueError, 'exist'):
                module.assemble_layout('linux-x64', binary, stage, output, '0.2.0')
            self.assertEqual((output / 'keep').read_text(), 'user data')

    def test_placeholder_credits_are_not_accepted_for_distribution(self):
        module = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage, binary = self.fixture(root)
            (stage / 'resources/chromium/THIRD-PARTY-CREDITS.html').write_text('<html><title>Credits</title>This is sample credits page. set generate_about_credits=true</html>')
            with self.assertRaisesRegex(ValueError, 'credits'):
                module.assemble_layout('linux-x64', binary, stage, root / 'output', '0.2.0')

    def test_deb_loads_an_apparmor_profile_that_keeps_the_chromium_sandbox(self):
        # GitHub issue #5: Ubuntu 23.10+ restricts unprivileged user namespaces, so the bundled
        # Chromium needs an AppArmor profile granting `userns` to start with its sandbox on.
        module = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage, binary = self.fixture(root)
            package_root = root / 'output'
            module.assemble_layout('linux-x64', binary, stage, package_root, '0.2.0')
            profile = (package_root / 'etc/apparmor.d/gulpsuite-chromium').read_text()
            self.assertIn('userns,', profile)
            self.assertIn('"/opt/gulpsuite/resources/chromium/chrome"', profile)
            self.assertNotIn('no-sandbox', profile)
            control = package_root / 'DEBIAN'
            self.assertEqual((control / 'conffiles').read_text(), '/etc/apparmor.d/gulpsuite-chromium\n')
            postinst = control / 'postinst'
            if os.name != 'nt':  # Windows has no POSIX execute bit; the .deb is built on Linux
                self.assertTrue(postinst.stat().st_mode & 0o111, 'postinst must be executable')
            self.assertIn('apparmor_parser -r', postinst.read_text())
            self.assertIn('|| true', postinst.read_text(), 'a profile problem must not fail the install')
            self.assertIn('apparmor_parser -R', (control / 'prerm').read_text())

    def test_run_installer_adds_the_apparmor_profile_only_for_root_installs(self):
        module = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage, binary = self.fixture(root)
            layout = root / 'layout'
            module.assemble_layout('linux-x64', binary, stage, layout, '0.2.0')
            run_file = root / 'setup.run'
            module.build_linux_setup_run(layout, run_file, '0.2.0')
            # The marker also appears inside the script's own `awk` line; split on the marker line.
            script = run_file.read_bytes().split(b'\n__GULPSUITE_ARCHIVE_BELOW__\n')[0].decode()
            self.assertIn('userns,', script)
            self.assertIn('$PREFIX/resources/chromium/chrome', script)
            self.assertIn('apparmor_parser -r', script)
            self.assertIn('apparmor_parser -R', script)
            self.assertIn('[ "$(id -u)" = "0" ]', script, 'only root may write /etc/apparmor.d')

    @unittest.skipIf(os.name == 'nt', 'POSIX setup.run installer; runs on the Linux runners')
    def test_linux_self_extracting_setup_run_installs_and_uninstalls_cleanly(self):
        import subprocess
        module = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stage, binary = self.fixture(root)
            layout = root / 'layout'
            module.assemble_layout('linux-x64', binary, stage, layout, '0.2.0')
            run_file = root / 'Gulpsuite-0.2.0-linux-x64-setup.run'
            module.build_linux_setup_run(layout, run_file, '0.2.0')
            self.assertTrue(run_file.is_file())
            prefix = root / 'installed-opt'
            env = {**os.environ, 'HOME': str(root / 'home')}
            subprocess.run(['sh', str(run_file), '--prefix', str(prefix), '--yes'], env=env, check=True)
            self.assertTrue((prefix / 'gulpsuite').is_file())
            self.assertTrue((prefix / 'resources/chromium/chrome').is_file())
            sentinel = prefix / 'user-sentinel.txt'
            sentinel.write_text('keep')
            subprocess.run(['sh', str(run_file), '--prefix', str(prefix), '--uninstall'], env=env, check=True)
            self.assertFalse((prefix / 'gulpsuite').exists())
            self.assertTrue(sentinel.is_file())

    def test_macos_dmg_retries_or_falls_back_to_makehybrid_on_resource_busy(self):
        from unittest import mock
        module = self.module()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            layout = root / 'layout'
            layout.mkdir()
            (layout / 'dummy.txt').write_text('hello')
            artifact = root / 'Gulpsuite-0.1.0-macos-x64.dmg'

            calls = []

            def fake_run(cmd, *args, **kwargs):
                calls.append(cmd)
                if cmd[:2] == ['hdiutil', 'create']:
                    res = mock.MagicMock()
                    res.returncode = 1
                    return res
                if cmd[:2] == ['hdiutil', 'makehybrid']:
                    out_idx = cmd.index('-o') + 1
                    Path(cmd[out_idx]).write_bytes(b'hybrid-dmg')
                elif cmd[:2] == ['hdiutil', 'convert']:
                    out_idx = cmd.index('-o') + 1
                    Path(cmd[out_idx]).write_bytes(b'udzo-dmg')
                res = mock.MagicMock()
                res.returncode = 0
                return res

            with mock.patch.object(module.subprocess, 'run', side_effect=fake_run), \
                 mock.patch('time.sleep', return_value=None):
                out = module.build_macos_dmg(layout, artifact)
            self.assertEqual(out, artifact)
            self.assertTrue((layout / '.metadata_never_index').is_file())
            self.assertEqual(artifact.read_bytes(), b'udzo-dmg')
            self.assertFalse(artifact.with_suffix('.hybrid.dmg').exists())


if __name__ == '__main__':
    unittest.main()
