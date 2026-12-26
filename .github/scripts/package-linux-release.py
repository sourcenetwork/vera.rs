#!/usr/bin/env python3
"""Bundle the normal Linux release binary with source provenance and checksums."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile


TARGET = 'x86_64-unknown-linux-gnu'
DAEMON = ['--no-default-features', '-p', 'verad']
BUILD_COMMAND = ['cargo', 'build', '--frozen', '--release', *DAEMON]
ROOT = Path(__file__).resolve().parents[2]
LICENSE = ROOT / 'LICENSE-MIT'
THIRD_PARTY_NOTICES = ROOT / 'THIRD-PARTY-NOTICES.txt'
MAX_NOTICES_BYTES = 8 * 1024 * 1024


def checked_output(root, command):
    return subprocess.run(command, cwd=root, check=True, capture_output=True,
                          text=True, timeout=30).stdout.strip()


def provenance(root):
    if checked_output(root, ['git', 'status', '--porcelain', '--untracked-files=no']):
        raise ValueError('release packaging requires unchanged tracked source')
    compiler = checked_output(root, ['rustc', '-vV'])
    if f'host: {TARGET}' not in compiler.splitlines():
        raise ValueError('release packaging supports the qualified Linux x86-64 host only')
    return {
        'format_version': 1,
        'source_commit': checked_output(root, ['git', 'rev-parse', 'HEAD']),
        'source_tree': checked_output(root, ['git', 'rev-parse', 'HEAD^{tree}']),
        'cargo_lock_sha256': hashlib.sha256((root / 'Cargo.lock').read_bytes()).hexdigest(),
        'toolchain_file_sha256': hashlib.sha256((root / 'rust-toolchain.toml').read_bytes()).hexdigest(),
        'rustc': compiler,
        'target': TARGET,
        'history_backend': 'regolith',
        'features': [],
        'profile': 'release',
        'build_command': BUILD_COMMAND,
        'required_shared_libraries': shared_libraries(checked_output(
            root, ['readelf', '--dynamic', '--wide', 'target/release/verad'])),
    }


def shared_libraries(dynamic_section):
    libraries = re.findall(r'\(NEEDED\).*Shared library: \[([^\]]+)\]', dynamic_section)
    if not libraries or any(not re.fullmatch(r'[A-Za-z0-9_+.-]{1,128}', name)
                            for name in libraries):
        raise ValueError('cannot identify release runtime libraries')
    return sorted(set(libraries))


def package(binary, output, metadata):
    executable = binary.read_bytes()
    # ELF64, little endian, x86-64. The hosted lifecycle test executes this binary.
    if (len(executable) < 64 or executable[:6] != b'\x7fELF\x02\x01'
            or executable[18:20] != b'\x3e\x00'):
        raise ValueError('release input is not a Linux x86-64 executable')
    license_text = LICENSE.read_bytes()
    if not license_text or len(license_text) > 64 * 1024:
        raise ValueError('invalid Vera license file')
    third_party_notices = THIRD_PARTY_NOTICES.read_bytes()
    if not third_party_notices or len(third_party_notices) > MAX_NOTICES_BYTES:
        raise ValueError('invalid third-party notices file')
    metadata = dict(metadata, binary_sha256=hashlib.sha256(executable).hexdigest())
    manifest = (json.dumps(metadata, sort_keys=True, indent=2) + '\n').encode()
    name = 'verad-x86_64-unknown-linux-gnu-regolith.tar.gz'
    output.mkdir(parents=True, exist_ok=True)
    archive = output / name
    with archive.open('xb') as destination:
        with gzip.GzipFile(filename='', fileobj=destination, mode='wb', mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode='w', format=tarfile.USTAR_FORMAT) as bundle:
                for filename, content, mode in [('verad', executable, 0o755),
                                                ('build.json', manifest, 0o644),
                                                ('LICENSE-MIT', license_text, 0o644),
                                                ('THIRD-PARTY-NOTICES.txt', third_party_notices, 0o644)]:
                    entry = tarfile.TarInfo(filename)
                    entry.size = len(content)
                    entry.mode = mode
                    bundle.addfile(entry, io.BytesIO(content))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    with (output / 'SHA256SUMS').open('x') as checksums:
        checksums.write(f'{digest}  {name}\n')
    return archive


def validate_notices_lockfile(lock_sha):
    header = THIRD_PARTY_NOTICES.read_text().partition('PACKAGE INDEX\n')[0]
    if f'Cargo.lock SHA-256: {lock_sha}' not in header.splitlines():
        raise ValueError('third-party notices do not match the release lockfile')


def validate_notice_inventory(root):
    tree = checked_output(root, ['cargo', 'tree', '--frozen', *DAEMON, '--target', TARGET,
                                '--edges', 'normal,build', '--prefix', 'none', '--format', '{p}',
                                '--color', 'never'])
    selected = set()
    for line in tree.splitlines():
        entry = re.match(r'^(\S+) v(\S+)', line)
        if not entry:
            raise ValueError(f'unexpected cargo tree entry: {line}')
        selected.add(entry.groups())

    header, _, body = (root / THIRD_PARTY_NOTICES.name).read_bytes().partition(b'PACKAGE INDEX\n')
    index, separator, texts = body.partition(b'LICENSE AND NOTICE TEXTS\n========================\n\n')
    listed, references = set(), set()
    for block in index.decode().removeprefix('=============\n').strip().split('\n\n'):
        title, *lines = block.splitlines() or ['']
        entry = re.fullmatch(r'(\S+) (\S+) \| .+', title)
        if not entry or entry.groups() in listed:
            raise ValueError(f'invalid third-party notice entry: {title}')
        listed.add(entry.groups())
        if not lines:
            raise ValueError(f'missing notice reference for {title}')
        for line in lines:
            ref = re.fullmatch(r'  ([0-9a-f]{64})  \S.*', line)
            if not ref:
                raise ValueError(f'invalid notice reference for {title}')
            references.add(ref[1].encode())

    parts = re.split(rb'^--- SHA-256 ([0-9a-f]{64}) ---\n', texts, flags=re.MULTILINE)
    if not separator or parts[0]:
        raise ValueError('invalid notice text section')
    for digest, content in zip(parts[1::2], parts[2::2]):
        if (digest not in references or not content.endswith(b'\n\n')
                or hashlib.sha256(content[:-2]).hexdigest().encode() != digest):
            raise ValueError(f'invalid notice text: {digest.decode()}')
        references.remove(digest)
    if references:
        raise ValueError('missing notice text')
    if selected != listed:
        missing = ', '.join(f'{name} {version}' for name, version in sorted(selected - listed))
        surplus = ', '.join(f'{name} {version}' for name, version in sorted(listed - selected))
        raise ValueError(f'third-party notices differ: missing: {missing or "none"}; surplus: {surplus or "none"}')
    if f'Packages: {len(listed)}'.encode() not in header.splitlines():
        raise ValueError('incorrect third-party notice package count')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    metadata = provenance(root)
    validate_notices_lockfile(metadata['cargo_lock_sha256'])
    validate_notice_inventory(root)
    package(root / 'target/release/verad', args.output, metadata)


if __name__ == '__main__':
    main()
