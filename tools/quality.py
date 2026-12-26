"""Run the pinned service analyzers. Missing coverage, exclusions and warnings block release."""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def check(root, libraries):
    def report(module, *args):
        run = subprocess.run([sys.executable, '-B', '-X', 'utf8', '-m', module, '--json', *args],
                             cwd=libraries, stdout=subprocess.PIPE, encoding='utf-8', timeout=120)
        if run.returncode:
            print(run.stdout, file=sys.stderr)
            raise SystemExit(run.returncode)
        return json.loads(run.stdout)

    inventory = report('analyzers.structure', root)
    projects = inventory['projects']
    if inventory['diagnostics'] or 'Messages.Domain' not in projects:
        raise SystemExit('Invalid Messages project inventory')
    print(f'QG618 passed ({len(projects)} Rattle projects)', flush=True)
    layout = report('analyzers.layout', root / 'src/Messages.Domain')
    if layout['diagnostics'] or not layout['modules']:
        raise SystemExit(f'QG022 failed: {layout}')
    print(f'QG022 passed ({len(layout["modules"])} domain modules)', flush=True)

    for name in projects:
        directory = root / 'src' / name
        domain = name == 'Messages.Domain'
        flags = ['--require-context', '--require-operations'] if domain else []
        files = report('analyzers', '--suite', 'all', *flags, directory)
        if not files or set(map(Path, files)) != set(directory.rglob('*.rt')):
            raise SystemExit(f'{name}: incomplete analyzer inventory')
        for path, result in files.items():
            if result['diagnostics'] or result['gaps'] or result.get('excluded'):
                raise SystemExit(f'{path}: {result}')
        if domain:
            operations = {op['operation'] for result in files.values() for op in result['operations']}
            if not {'send_message', 'add_attachment', 'read_message'} <= operations:
                raise SystemExit(f'Incomplete Messages command coverage: {sorted(operations)}')
            print('Recognized domain operations:', ', '.join(sorted(operations)))
        print(f'PASS {name}: {len(files)} sources, no diagnostics, gaps or exclusions', flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('libraries', type=Path, help='clean checkout of the pinned DTF libraries')
    check(Path(__file__).resolve().parents[1], cli.parse_args().libraries.resolve(strict=True))
