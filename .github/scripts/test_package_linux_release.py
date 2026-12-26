import hashlib
import importlib.util
import json
import re
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'release', Path(__file__).with_name('package-linux-release.py'))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class LinuxReleaseBundle(unittest.TestCase):
    def test_archive_is_reproducible_and_contains_binary_provenance_and_license(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'verad'
            executable = bytearray(64)
            executable[:6] = b'\x7fELF\x02\x01'
            executable[18:20] = b'\x3e\x00'
            binary.write_bytes(executable)
            (root / 'validator.key').write_text('private material')
            metadata = {'source_commit': 'a' * 40, 'features': []}
            first = release.package(binary, root / 'first', metadata)
            self.assertEqual(first.name, 'verad-x86_64-unknown-linux-gnu-regolith.tar.gz')
            binary.touch()
            second = release.package(binary, root / 'second', metadata)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            expected = f'{hashlib.sha256(first.read_bytes()).hexdigest()}  {first.name}\n'
            self.assertEqual((first.parent / 'SHA256SUMS').read_text(), expected)
            with tarfile.open(first) as archive:
                self.assertEqual(archive.getnames(), ['verad', 'build.json', 'LICENSE-MIT', 'THIRD-PARTY-NOTICES.txt'])
                self.assertEqual(archive.extractfile('verad').read(), executable)
                self.assertEqual(archive.extractfile('LICENSE-MIT').read(), release.LICENSE.read_bytes())
                self.assertEqual(archive.extractfile('THIRD-PARTY-NOTICES.txt').read(), release.THIRD_PARTY_NOTICES.read_bytes())
                manifest = json.load(archive.extractfile('build.json'))
                self.assertEqual(manifest['binary_sha256'], hashlib.sha256(executable).hexdigest())
                self.assertEqual(manifest['source_commit'], 'a' * 40)
                for entry in archive.getmembers():
                    self.assertEqual((entry.uid, entry.gid, entry.mtime), (0, 0, 0))
                self.assertEqual(archive.getmember('verad').mode, 0o755)
                self.assertEqual(archive.getmember('build.json').mode, 0o644)
                self.assertEqual(archive.getmember('LICENSE-MIT').mode, 0o644)
            self.assertEqual(metadata, {'source_commit': 'a' * 40, 'features': []})
            with self.assertRaises(FileExistsError):
                release.package(binary, first.parent, metadata)
            self.assertEqual((first.parent / 'SHA256SUMS').read_text(), expected)

    def test_other_inputs_fail_before_creating_an_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'verad'
            output = root / 'output'
            for content in (b'private material', b'\x7fELF\x01\x01' + bytes(64),
                            b'\x7fELF\x02\x02' + bytes(64), b'\x7fELF\x02\x01' + bytes(64)):
                binary.write_bytes(content)
                with self.assertRaises(ValueError):
                    release.package(binary, output, {})
                self.assertFalse(output.exists())

    def test_missing_or_invalid_license_fails_before_creating_an_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'verad'
            binary.write_bytes(b'\x7fELF\x02\x01' + bytes(12) + b'\x3e\x00' + bytes(44))
            license_file = root / 'LICENSE-MIT'
            output = root / 'output'
            with patch.object(release, 'LICENSE', license_file):
                with self.assertRaises(FileNotFoundError):
                    release.package(binary, output, {})
                for content in (b'', bytes(64 * 1024 + 1)):
                    license_file.write_bytes(content)
                    with self.assertRaisesRegex(ValueError, 'invalid Vera license'):
                        release.package(binary, output, {})
                    self.assertFalse(output.exists())

    def test_missing_or_invalid_third_party_notices_fail_before_packaging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'verad'
            binary.write_bytes(b'\x7fELF\x02\x01' + bytes(12) + b'\x3e\x00' + bytes(44))
            notices = root / 'notices'
            output = root / 'output'
            with patch.object(release, 'THIRD_PARTY_NOTICES', notices):
                with self.assertRaises(FileNotFoundError):
                    release.package(binary, output, {})
                for content in (b'', bytes(release.MAX_NOTICES_BYTES + 1)):
                    notices.write_bytes(content)
                    with self.assertRaisesRegex(ValueError, 'invalid third-party notices'):
                        release.package(binary, output, {})
                    self.assertFalse(output.exists())

    def test_notice_inventory_must_match_the_release_lockfile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'verad'
            binary.write_bytes(b'\x7fELF\x02\x01' + bytes(12) + b'\x3e\x00' + bytes(44))
            notices = root / 'notices'
            notices.write_text('Cargo.lock SHA-256: ' + 'a' * 64 + '\n')
            with patch.object(release, 'THIRD_PARTY_NOTICES', notices):
                with self.assertRaisesRegex(ValueError, 'do not match'):
                    release.validate_notices_lockfile('b' * 64)
                release.validate_notices_lockfile('a' * 64)

    def test_repository_notices_match_cargo_lock(self):
        lock = (release.ROOT / 'Cargo.lock').read_bytes()
        release.validate_notices_lockfile(hashlib.sha256(lock).hexdigest())

    @staticmethod
    def shared_notices(lock):
        digest = hashlib.sha256(b'shared license').hexdigest()
        reference = f'  {digest}  LICENSE\n'
        return (f'Cargo.lock SHA-256: {lock}\nPackages: 2\nPACKAGE INDEX\n=============\n\n'
                f'verad 0.3.0 | MIT\n{reference}\ncodec 1.0.0 | MIT\n{reference}\n'
                'LICENSE AND NOTICE TEXTS\n========================\n\n'
                f'--- SHA-256 {digest} ---\nshared license\n\n')

    def test_feature_selection_can_change_without_changing_the_lockfile(self):
        lock = 'a' * 64
        with tempfile.TemporaryDirectory() as directory:
            notices = Path(directory) / 'notices'
            notices.write_text(self.shared_notices(lock))
            with patch.object(release, 'THIRD_PARTY_NOTICES', notices), \
                    patch.object(release, 'checked_output') as tree:
                tree.return_value = 'verad v0.3.0 (/app)\ncodec v1.0.0\ncodec v1.0.0 (*)'
                release.validate_notice_inventory(Path(directory))
                tree.assert_called_once_with(Path(directory), [
                    'cargo', 'tree', '--frozen', '--no-default-features', '-p', 'verad',
                    '--target', 'x86_64-unknown-linux-gnu', '--edges', 'normal,build',
                    '--prefix', 'none', '--format', '{p}', '--color', 'never'])
                tree.return_value = 'verad v0.3.0 (/app)\ncodec v2.0.0 (proc-macro)'
                release.validate_notices_lockfile(lock)
                with self.assertRaisesRegex(ValueError, 'missing: codec 2.0.0; surplus: codec 1.0.0'):
                    release.validate_notice_inventory(Path(directory))

    def test_each_package_must_reference_a_notice_even_when_text_is_shared(self):
        with tempfile.TemporaryDirectory() as directory:
            notices = Path(directory) / 'notices'
            valid = self.shared_notices('a' * 64)
            with patch.object(release, 'THIRD_PARTY_NOTICES', notices), \
                    patch.object(release, 'checked_output', return_value='verad v0.3.0\ncodec v1.0.0'):
                notices.write_text(re.sub(r'^  .+ LICENSE\n', '', valid, count=1, flags=re.MULTILINE))
                with self.assertRaisesRegex(ValueError, 'verad 0.3.0'):
                    release.validate_notice_inventory(Path(directory))
                notices.write_text(valid.replace('shared license', 'changed license'))
                with self.assertRaisesRegex(ValueError, 'notice text'):
                    release.validate_notice_inventory(Path(directory))

    def test_commonware_notices_include_vendored_licenses(self):
        index = release.THIRD_PARTY_NOTICES.read_text().split('LICENSE AND NOTICE TEXTS', 1)[0]
        for package, path, digest in (
                ('cryptography-fn-dsa', 'cryptography/fn-dsa/src/fn_dsa/LICENSE',
                 '6b0382b16279f26ff69014300541967a356a666eb0b91b422f6862f6b7dad17e'),
                ('cryptography', 'cryptography/src/reed_solomon/LICENSE',
                 '22490266f0ca22a226b60b92151eb5e26a990b80324242e2c3d46beb5ce2dd31'),
                ('parallel', 'parallel/src/rayon/LICENSE-APACHE',
                 'a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2'),
                ('parallel', 'parallel/src/rayon/LICENSE-MIT',
                 '0621878e61f0d0fda054bcbe02df75192c28bde1ecc8289cbd86aeba2dd72720')):
            with self.subTest(path=path):
                entry = index.partition(f'\ncommonware-{package} ')[2].partition('\n\n')[0]
                self.assertRegex(entry, rf'(?m)^  {digest}  .*{re.escape(path)}$')

    def test_notice_inventory_preserves_referenced_texts(self):
        notices = release.THIRD_PARTY_NOTICES.read_bytes()
        index, texts = notices.split(b'LICENSE AND NOTICE TEXTS\n========================\n\n', 1)
        references = set(re.findall(rb'^  ([0-9a-f]{64})  ', index, re.MULTILINE))
        parts = re.split(rb'--- SHA-256 ([0-9a-f]{64}) ---\n', texts)
        self.assertEqual(parts[0], b'')
        self.assertTrue(references)
        found = set()
        self.assertEqual(len(parts[1::2]), len(parts[2::2]))
        for digest, content in zip(parts[1::2], parts[2::2]):
            self.assertTrue(content.endswith(b'\n\n'))
            self.assertEqual(hashlib.sha256(content[:-2]).hexdigest().encode(), digest)
            found.add(digest)
        self.assertEqual(references, found)

    def test_runtime_dependencies_are_names_without_loader_paths(self):
        dynamic = (' 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n'
                   ' 0x0000000000000001 (NEEDED) Shared library: [libstdc++.so.6]\n'
                   ' 0x000000000000001d (RUNPATH) Library runpath: [/private/build]\n')
        self.assertEqual(release.shared_libraries(dynamic), ['libc.so.6', 'libstdc++.so.6'])
        for invalid in ('', '(NEEDED) Shared library: [/private/build/libc.so.6]'):
            with self.assertRaises(ValueError):
                release.shared_libraries(invalid)

    def test_release_provenance_identifies_regolith_without_optional_features(self):
        outputs = ['', 'host: x86_64-unknown-linux-gnu', 'a' * 40, 'b' * 40,
                   '(NEEDED) Shared library: [libc.so.6]']
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'Cargo.lock').write_text('locked dependencies')
            (root / 'rust-toolchain.toml').write_text('pinned toolchain')
            with patch.object(release, 'checked_output', side_effect=outputs):
                manifest = release.provenance(root)
        self.assertEqual(manifest['history_backend'], 'regolith')
        self.assertEqual(manifest['features'], [])
        self.assertEqual(manifest['build_command'],
                         ['cargo', 'build', '--frozen', '--release',
                          '--no-default-features', '-p', 'verad'])

    def test_modified_source_or_wrong_host_cannot_supply_provenance(self):
        with patch.object(release, 'checked_output', return_value=' M Cargo.toml') as command:
            with self.assertRaisesRegex(ValueError, 'unchanged tracked source'):
                release.provenance(Path('.'))
            self.assertEqual(command.call_count, 1)
        with patch.object(release, 'checked_output', side_effect=['', 'host: aarch64-apple-darwin']):
            with self.assertRaisesRegex(ValueError, 'qualified Linux'):
                release.provenance(Path('.'))


if __name__ == '__main__':
    unittest.main()
