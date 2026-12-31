"""Authorized harmless live demonstration. Run explicitly on the lab VM."""
import hashlib
import json
from pathlib import Path
import subprocess
import time
from datetime import datetime, timezone


def command(*args):
    return subprocess.check_output(list(args), text=True, stderr=subprocess.DEVNULL, timeout=90)


def main():
    folder = Path('reports/falco-live') / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    folder.mkdir(parents=True)
    start = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    command('kubectl', '-n', 'falco', 'rollout', 'status', 'daemonset/falco', '--timeout=60s')
    command('kubectl', '-n', 'falco', 'exec', 'daemonset/falco', '-c', 'falco', '--',
            'falco', '--validate', '/etc/falco/rules.d/securequote.yaml')
    pods = json.loads(command('kubectl', '-n', 'securequote', 'get', 'pods', '-l',
                             'app.kubernetes.io/name=securequote', '-o', 'json'))['items']
    pod = next(p['metadata']['name'] for p in pods if p['status']['phase'] == 'Running')
    command('kubectl', '-n', 'securequote', 'exec', pod, '--', '/bin/sh', '-c', ':')
    uid = command('kubectl', '-n', 'securequote', 'exec', pod, '--', '/usr/bin/id', '-u').strip()
    # Open only: the non-root process must be denied. Never read bytes or change a file.
    program = 'import os\ntry:\n fd=os.open("/etc/shadow",os.O_RDONLY);os.close(fd);raise SystemExit(1)\nexcept PermissionError:\n print("denied-as-expected")'
    command('kubectl', '-n', 'securequote', 'exec', pod, '--', 'python', '-c', program)
    expected = {'SecureQuote unexpected shell', 'SecureQuote unexpected executable', 'SecureQuote sensitive file attempt'}
    alerts = {}
    for _ in range(8):
        raw = command('kubectl', '-n', 'falco', 'logs', 'daemonset/falco', '-c', 'falco', '--since-time=' + start)
        for line in raw.splitlines():
            try: row = json.loads(line)
            except ValueError: continue
            fields = row.get('output_fields', {})
            if row.get('rule') in expected and fields.get('k8s.ns.name') == 'securequote' and fields.get('k8s.pod.name') == pod:
                alerts[row['rule']] = {'time': row.get('time'), 'rule': row['rule'], 'priority': row.get('priority'),
                    'fields': {k: fields[k] for k in ('k8s.ns.name', 'k8s.pod.name', 'container.name', 'proc.name', 'user.uid', 'evt.res') if k in fields}}
        if set(alerts) == expected: break
        time.sleep(2)
    ds = json.loads(command('kubectl', '-n', 'falco', 'get', 'daemonset', 'falco', '-o', 'json'))
    response = command('kubectl', '-n', 'securequote', 'exec', pod, '--', 'python', '-c',
                       'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8000/health").read().decode())')
    metrics = command('kubectl', 'get', '--raw',
                      '/api/v1/namespaces/falco/services/falco-metrics:metrics/proxy/metrics')
    engine = any(line.startswith('falcosecurity_scap_engine_name_info{')
                 and 'engine_name="modern_bpf"' in line and line.endswith(' 1') for line in metrics.splitlines())
    source = Path(__file__).resolve().parent
    report = {'timestamp': start, 'rule_validation': 'PASS', 'daemonset_ready': ds['status'].get('numberReady', 0),
              'image': ds['spec']['template']['spec']['containers'][0]['image'], 'driver': 'modern_ebpf',
              'engine_metrics': 'PASS' if engine else 'FAIL', 'application_uid': uid,
              'versions': json.loads((source / 'versions.json').read_text()),
              'configuration_sha256': {str(p.relative_to(source)): hashlib.sha256(p.read_bytes()).hexdigest()
                                       for p in (source / 'values.yaml', source / 'rules/securequote.yaml')},
              'alerts': list(alerts.values()), 'health': json.loads(response),
              'status': 'PASS' if set(alerts) == expected and engine and uid == '10001'
                        and json.loads(response) == {'status': 'healthy'} else 'FAIL'}
    (folder / 'validation.json').write_text(json.dumps(report, indent=2) + '\n')
    (folder / 'checksums.json').write_text(json.dumps({'validation.json': hashlib.sha256((folder / 'validation.json').read_bytes()).hexdigest()}, indent=2) + '\n')
    print(json.dumps({'status': report['status'], 'detected_rules': sorted(alerts), 'evidence': str(folder)}))
    return 0 if report['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
