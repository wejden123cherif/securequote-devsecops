"""Sanitize local CD/Falco evidence into a read-only, timestamped metrics snapshot.

Run explicitly by the operator on Ubuntu; not by the unprivileged exporter.
It neither deploys an image nor changes application or admission policies.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess


def capture(root):
    root = Path(root)
    raw = subprocess.check_output(['journalctl', '-u', 'securequote-cd.service', '--since', '24 hours ago',
                                   '--output=cat', '--no-pager'], text=True, stderr=subprocess.DEVNULL, timeout=30)
    records = []
    for line in raw.splitlines():
        try: row = json.loads(line)
        except ValueError: continue
        release = row.get('release') or {}
        if (row.get('repository') == 'wejden123cherif/securequote-devsecops'
                and re.fullmatch(r'[0-9a-f]{40}', release.get('commit', ''))
                and re.fullmatch(r'ghcr.io/wejden123cherif/securequote-devsecops@sha256:[0-9a-f]{64}', release.get('image', ''))):
            records.append(row)
    controls = []
    if records:
        row = records[-1]
        clean = row.get('status') in {'DEPLOYED', 'ALREADY_DEPLOYED', 'RECOVERED'} and row.get('health') == row.get('rollout') == row.get('signature_verification') == 'PASS'
        controls.append({'control': 'CD deployment', 'status': 'PASS' if clean else 'ERROR', 'observed_at': row['timestamp'],
                         'commit': row['release']['commit'], 'run_id': str(row['release']['run_id']), 'basis': 'sanitized local CD journal'})
        admitted = next((r for r in reversed(records) if r.get('kyverno_admission') == 'PASS'
                         and r['release']['image'] == row['release']['image']), None)
        if admitted:
            controls.append({'control': 'Kyverno', 'status': 'PASS', 'observed_at': admitted['timestamp'],
                             'commit': admitted['release']['commit'], 'run_id': str(admitted['release']['run_id']),
                             'basis': 'CD agent admission canaries; not a complete independent policy audit'})
    paths = sorted((root / 'reports/falco-live').glob('*/validation.json'))
    if paths:
        row = json.loads(paths[-1].read_text())
        controls.append({'control': 'Falco', 'status': row['status'], 'observed_at': row['timestamp'],
                         'basis': 'explicit harmless live runtime test', 'detected_rules': len(row.get('alerts', []))})
    report = {'schema_version': 1, 'captured_at': datetime.now(timezone.utc).isoformat(), 'controls': controls}
    folder = root / 'reports/runtime-observability'
    folder.mkdir(parents=True, exist_ok=True)
    destination = folder / 'runtime.json'
    destination.write_text(json.dumps(report, indent=2) + '\n')
    (folder / 'checksums.json').write_text(json.dumps({'runtime.json': hashlib.sha256(destination.read_bytes()).hexdigest()}, indent=2) + '\n')
    return report


if __name__ == '__main__':
    print(json.dumps(capture(Path.cwd())))
