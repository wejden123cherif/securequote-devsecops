"""Render reviewed config/catalog/dashboard and a minimal local build context."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil

import yaml

ROOT = Path(__file__).resolve().parents[1]


def render(output: Path):
    output.mkdir(parents=True, exist_ok=True)
    build = output / 'build'
    (build / 'scripts').mkdir(parents=True, exist_ok=True)
    sources = {'collector.py': 'monitoring/exporter/collector.py', 'Dockerfile': 'monitoring/exporter/Dockerfile',
               'scripts/security_policy.py': 'scripts/security_policy.py', 'scripts/__init__.py': 'scripts/__init__.py'}
    for target, source in sources.items(): shutil.copyfile(ROOT / source, build / target)
    digest = hashlib.sha256(b''.join((build / name).read_bytes() for name in sorted(sources))).hexdigest()[:20]
    resources = list(yaml.safe_load_all((ROOT / 'monitoring/prometheus/resources.yaml').read_text()))
    deployment = next(d for d in resources if d['kind'] == 'Deployment')
    image = 'securequote-security-exporter:' + digest
    deployment['spec']['template']['spec']['containers'][0]['image'] = image
    catalog = yaml.safe_load((ROOT / 'security/controls.yml').read_text(encoding='utf-8'))['controls']
    public_catalog = [{k: row[k] for k in ('id', 'name', 'iso', 'dora')} for row in catalog]
    config = {'repository_id': 1513834601, 'workflow_id': 470860126, 'history_limit': 20}
    resources.insert(1, {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {
        'name': 'security-exporter-config', 'namespace': 'securequote-observability'}, 'data': {
        'config.json': json.dumps(config), 'catalog.json': json.dumps(public_catalog)}})
    runtime = ROOT / 'reports/runtime-observability/runtime.json'
    if runtime.exists():
        resources[1]['data']['runtime.json'] = runtime.read_text(encoding='utf-8')
    dashboard = (ROOT / 'monitoring/grafana/securequote-dashboard.json').read_text(encoding='utf-8')
    resources.append({'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {
        'name': 'securequote-security-dashboard', 'namespace': 'securequote-observability',
        'labels': {'grafana_dashboard': '1'}}, 'data': {'securequote-security.json': dashboard}})
    (output / 'resources.yaml').write_text(yaml.safe_dump_all(resources, sort_keys=False), encoding='utf-8')
    (output / 'image.txt').write_text(image + '\n', newline='\n')
    print(json.dumps({'image': image, 'output': str(output), 'dashboard_uid': 'securequote-security'}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('reports/monitoring-rendered'))
    render(parser.parse_args().output)
