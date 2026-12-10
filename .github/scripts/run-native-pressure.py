#!/usr/bin/env python3
"""Run the exact prebuilt admission fixture with source and binary provenance."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

CASES = ('pipelined_admission_preserves_work_when_quorum_recovers',
         'pipelined_multiworker_admission_preserves_each_sequence_when_quorum_recovers')


def failure_provenance(directory, node, runner, case):
    spec = importlib.util.spec_from_file_location(
        'pressure_qualification', Path(__file__).with_name('qualify-native-pressure.py'))
    qualification = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(qualification)
    try:
        manifest = json.loads(qualification.mixed.read_bounded(directory / 'manifest.json', 65536))
        return {'provenance_available': True,
                **qualification.provenance(manifest, node, runner, case)}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return {'provenance_available': False}


def executable(metadata, workspace):
    candidates = set()
    for line in metadata.read_text().splitlines():
        row = json.loads(line)
        if (row.get('reason') == 'compiler-artifact'
                and row['target']['name'] == 'native_pressure'
                and row['profile']['test'] and row.get('executable')):
            candidates.add(Path(row['executable']).resolve(strict=True))
    if len(candidates) != 1:
        raise ValueError('one native pressure executable is required')
    result = candidates.pop()
    release_deps = workspace / 'target/release/deps'
    release_build = workspace / 'target/release/build'
    if result.parent != release_deps and release_build not in result.parents:
        raise ValueError('pressure fixture must use the release build')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-metadata', required=True, type=Path)
    parser.add_argument('--directory', required=True, type=Path)
    parser.add_argument('--logs', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--case', choices=CASES, default=CASES[0])
    args = parser.parse_args()
    args.output.write_text(json.dumps({'qualified': False, 'failure_stage': 'setup',
                                      'case': args.case}) + '\n')
    workspace = Path.cwd().resolve()
    runner = executable(args.build_metadata, workspace)
    node = workspace / 'target/release/verad'
    code = subprocess.run([
        sys.executable, 'tools/performance/record.py', '--node', str(node),
        '--runner', str(runner), '--output', str(args.directory),
        '--history', 'regolith', '--rust-log', 'warn,vera_storage=info',
        '--timeout-seconds', '840', '--',
        args.case,
        '--exact', '--nocapture', '--test-threads=1',
    ]).returncode
    if code:
        args.output.write_text(json.dumps({
            'qualified': False, 'failure_stage': 'process', 'runner_exit_code': code,
            'case': args.case,
            **failure_provenance(args.directory, node, runner, args.case),
        }) + '\n')
    try:
        args.logs.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor = os.open(args.logs / 'test-output.log', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'wb') as output:
            for name in ('workload.jsonl', 'stderr.log'):
                path = args.directory / name
                if not code or path.exists():
                    output.write(path.read_bytes())
        (args.logs / 'test-exit-code').write_text(str(code) + '\n')
    finally:
        if code:
            raise SystemExit(code)
    subprocess.run([
        sys.executable, '.github/scripts/qualify-native-pressure.py',
        '--directory', str(args.directory), '--node', str(node),
        '--runner', str(runner), '--output', str(args.output),
        '--case', args.case,
    ], check=True)


if __name__ == '__main__':
    main()
