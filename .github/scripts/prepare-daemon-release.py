#!/usr/bin/env python3
"""Bind independently reproduced daemon assets to an existing version tag."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tomllib


REPRODUCTION = runpy.run_path(str(Path(__file__).with_name('reproducible-linux-release.py')))
RELEASE_SECTIONS = ('Changes since ', 'Client crates')
FIRST_RELEASE_QUALIFICATION = (
    '- Qualified with multi-validator clusters on a single host: the canonical and extended '
    'end-to-end suites, the Linux recovery and crash-injection suites, and native authorization, '
    'restart and revocation against this exact binary. The published client crates were exercised '
    "against the daemon with finality trust taken from the deployment's own genesis record.\n"
    '- Not qualified across separate hosts. Behaviour under wide-area latency and partitions '
    'between hosts has not been measured.\n'
    '- Not qualified together with a specific Orbis service version.\n'
    '- A validator that state syncs past the epoch midpoint sits out that epoch\'s resharing, '
    'reducing the available quorum.\n'
)


def validate_tag(tag):
    if not re.fullmatch(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', tag):
        raise ValueError('release tag must be vMAJOR.MINOR.PATCH')
    return tag[1:]


def parse_version(text):
    return tuple(int(part) for part in text.split('.'))


def release_record(root, version):
    """Return the checked-in changes and client crate sections for this version."""
    relative = f'docs/releases/{version}.md'
    path = root / relative
    if not path.is_file():
        raise ValueError(f'release notes record {relative} is missing; '
                         'add it to the tagged source before releasing')
    record = path.read_text().strip()
    sections = re.split(r'^## ', record, flags=re.MULTILINE)
    if sections[0] or len(sections) != len(RELEASE_SECTIONS) + 1:
        raise ValueError(f'{relative} must consist of the sections '
                         '"## Changes since <previous version>" and "## Client crates"')
    for section, expected in zip(sections[1:], RELEASE_SECTIONS):
        heading, _, body = section.partition('\n')
        if not heading.startswith(expected) or not body.strip():
            raise ValueError(f'{relative} needs a nonempty "## {expected.strip()}" section')
        if re.search(r'^#', body, flags=re.MULTILINE):
            raise ValueError(f'{relative} section "{heading}" must not contain headings')
    previous = sections[1].partition('\n')[0][len(RELEASE_SECTIONS[0]):]
    if (not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', previous)
            or parse_version(previous) >= parse_version(version)):
        raise ValueError(f'{relative} must name an earlier version in "## Changes since"')
    return record + '\n'


def release_notes(tag, source, record):
    version = parse_version(validate_tag(tag))
    if version < (0, 3, 0):
        qualification = FIRST_RELEASE_QUALIFICATION
    else:
        qualification = ''
    return (
        f'Vera {tag}\n\nSource: `{source}`\n\n'
        'Linux x86-64 daemon with Regolith history. The archive includes the executable '
        'and its build provenance. Verify SHA256SUMS before extracting. '
        'release.json records the two clean-build comparison.\n\n'
        f'{record}\n'
        '## Formats\n\n'
        'A release does not read data directories, genesis records or blocks '
        'written by a release with another format version; start every '
        'deployment from fresh state.\n\n'
        f'## Qualification and limits\n\n{qualification}\n'
        f'[Scope, operating limits and recovery instructions](https://github.com/'
        f'sourcenetwork/vera.rs/blob/{source}/docs/release-qualification.md).\n')


def output(root, command):
    return subprocess.check_output(command, cwd=root, text=True, timeout=60).strip()


def validate_release_dependencies(root):
    with (root / 'Cargo.lock').open('rb') as stream:
        packages = tomllib.load(stream)['package']
    git_packages = sorted({pkg['name'] for pkg in packages if pkg.get('source', '').startswith('git+')})
    if git_packages:
        raise ValueError('tagged releases require published dependencies; git sources: ' + ', '.join(git_packages))


def validate(root, source, tag):
    REPRODUCTION['validate_source'](source)
    version = validate_tag(tag)
    if output(root, ['git', 'status', '--porcelain', '--untracked-files=no']):
        raise ValueError('release preparation requires unchanged tracked source')
    if output(root, ['git', 'rev-parse', 'HEAD']) != source:
        raise ValueError('checkout differs from release source')
    if output(root, ['git', 'rev-parse', '--verify', f'refs/tags/{tag}^{{commit}}']) != source:
        raise ValueError('release tag differs from release source')
    release_record(root, version)
    validate_release_dependencies(root)
    metadata = json.loads(output(root, ['cargo', 'metadata', '--offline', '--no-deps',
                                        '--format-version', '1']))
    config = json.loads((root / '.github/release-packages.json').read_text())
    members = set(metadata['workspace_members'])
    versions = {package['name']: package['version'] for package in metadata['packages']
                if package['id'] in members}
    for name in ['verad'] + config['packages']:
        if versions.get(name) != version:
            raise ValueError(f'{name} version differs from release tag')
    return version


def prepare(root, source, tag, first, second, destination):
    version = validate(root, source, tag)
    record = release_record(root, version)
    evidence = REPRODUCTION['compare'](first, second, source)
    metadata, _, _ = REPRODUCTION['bundle'](first, source)
    if metadata['source_tree'] != output(root, ['git', 'rev-parse', 'HEAD^{tree}']):
        raise ValueError('release provenance differs from checkout tree')
    for filename, field in (('Cargo.lock', 'cargo_lock_sha256'),
                            ('rust-toolchain.toml', 'toolchain_file_sha256')):
        if metadata[field] != hashlib.sha256((root / filename).read_bytes()).hexdigest():
            raise ValueError('release provenance differs from checkout ' + filename)
    destination.mkdir(parents=True, exist_ok=False)
    archive = REPRODUCTION['ARCHIVE']
    shutil.copyfile(first / archive, destination / archive)
    evidence.update(version=version, tag=tag)
    (destination / 'release.json').write_text(json.dumps(evidence, sort_keys=True, indent=2) + '\n')
    checksums = []
    for filename in (archive, 'release.json'):
        with (destination / filename).open('rb') as stream:
            checksums.append(f"{REPRODUCTION['digest'](stream)}  {filename}\n")
    (destination / 'SHA256SUMS').write_text(''.join(checksums))
    (destination / 'release-notes.md').write_text(release_notes(tag, source, record))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True)
    parser.add_argument('--tag', required=True)
    parser.add_argument('--root', type=Path, required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('validate')
    bundle = commands.add_parser('prepare')
    bundle.add_argument('--first', type=Path, required=True)
    bundle.add_argument('--second', type=Path, required=True)
    bundle.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'validate':
        validate(args.root, args.source, args.tag)
    else:
        prepare(args.root, args.source, args.tag, args.first, args.second, args.output)


if __name__ == '__main__':
    main()
