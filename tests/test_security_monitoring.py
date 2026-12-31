"""Synthetic evidence only: never contacts GitHub, Grafana, Falco or Kubernetes."""
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import zipfile
from urllib.error import HTTPError

import pytest
import yaml

from monitoring.exporter import collector as m
from monitoring import render
from tests.test_security_policy import report, finding, IMAGE


def source():
    return {"id": 123, "run_number": 10, "run_attempt": 1, "head_sha": "a" * 40,
            "repository": {"id": 999, "full_name": m.REPO}, "created_at": datetime.now(timezone.utc).isoformat(),
            "event": "push", "head_branch": "main", "status": "completed", "conclusion": "failure", "workflow_id": 456}


def files(job, controls, **extra):
    data = {"status.json": {"schema_version": 1, "context": m.scope(source(), 1), "job": job,
                            "controls": controls, "decision": "FAIL" if job == "gate" else "PASS"}, **extra}
    return {key: json.dumps(value).encode() for key, value in data.items()}


def artifact(job, identifier=1):
    return {"id": identifier, "name": f"evidence-{job}-1", "digest": "sha256:" + "b" * 64,
            "workflow_run": {"id": 123, "head_sha": "a" * 40, "repository_id": 999}}


def test_real_count_semantics_synthetic_fixture():
    payload = files('container', {'trivy': {'status': 'FAIL', 'exit_code': 0}, 'grype': {'status': 'INFORMATIONAL', 'exit_code': 0}},
        **{'build.json': {'context': m.scope(source(), 1), 'image_id': IMAGE},
           'trivy.json': report([finding('CRITICAL', '2'), finding('CRITICAL'), finding('HIGH')]),
           'grype.json': {'descriptor': {'name': 'grype'}, 'source': {'type': 'sbom'},
                          'matches': [{'vulnerability': {'id': 'TEST', 'severity': 'Critical'}, 'artifact': {'name': 'test'}}]}})
    normalized = m.normalize(source(), 1, [artifact('container')], lambda _: payload)
    assert normalized['vulnerabilities']['trivy']['CRITICAL'] == 2
    assert normalized['fixes'] == {'available': 1, 'unavailable': 1}
    assert normalized['vulnerabilities']['grype']['CRITICAL'] == 1
    assert normalized['controls']['trivy'] == 'FAIL' and normalized['controls']['grype'] == 'INFORMATIONAL'
    assert normalized['conclusion'] == 'failure'


@pytest.mark.parametrize('state', ['ERROR', 'SKIPPED'])
def test_failed_or_skipped_scans_do_not_become_zero(state):
    normalized = m.normalize(source(), 1, [artifact('container')],
        lambda _: files('container', {'trivy': {'status': state}}))
    assert normalized['controls']['trivy'] == state and 'trivy' not in normalized['vulnerabilities']
    assert not normalized['fixes']


def test_missing_reports_are_missing_not_pass():
    row = m.normalize(source(), 1, [], lambda _: pytest.fail('No artifact should be downloaded'))
    assert set(row['controls'].values()) == {'MISSING_EVIDENCE'} and not row['vulnerabilities']
    text = m.metrics({'runs': [row]}, [])
    assert 'securequote_vulnerabilities{' not in text and '} -3' in text


def test_secret_values_never_survive_normalization_or_metrics():
    redacted = {'RuleID': 'TEST', 'Secret': 'REDACTED', 'Match': 'REDACTED', 'File': 'PRIVATE-SOURCE'}
    payload = files('secrets', {'gitleaks-git': {'status': 'FAIL', 'exit_code': 10}, 'gitleaks-dir': {'status': 'FAIL', 'exit_code': 10}},
                    **{'gitleaks-git.json': [redacted], 'gitleaks-dir.json': [redacted]})
    row = m.normalize(source(), 1, [artifact('secrets')], lambda _: payload)
    assert row['secrets'] == {'gitleaks-git': 1, 'gitleaks-dir': 1}
    assert 'PRIVATE' not in json.dumps(row) + m.metrics({'runs': [row]}, [])


@pytest.mark.parametrize('fault', ['context', 'image', 'malformed', 'recorded-pass'])
def test_inconsistent_source_cannot_create_clean_vulnerability_counts(fault):
    payload = files('container', {'trivy': {'status': 'FAIL', 'exit_code': 0}},
        **{'build.json': {'context': m.scope(source(), 1), 'image_id': IMAGE}, 'trivy.json': report([finding('CRITICAL', '2')])})
    if fault == 'context':
        data = json.loads(payload['status.json']); data['context']['commit'] = 'c' * 40; payload['status.json'] = json.dumps(data).encode()
    elif fault == 'image':
        data = json.loads(payload['trivy.json']); data['Metadata']['ImageID'] = 'wrong'; payload['trivy.json'] = json.dumps(data).encode()
    elif fault == 'malformed': payload['trivy.json'] = b'bad-json'
    else:
        data = json.loads(payload['status.json']); data['controls']['trivy']['status'] = 'PASS'; payload['status.json'] = json.dumps(data).encode()
    row = m.normalize(source(), 1, [artifact('container')], lambda _: payload)
    assert row['controls']['trivy'] == 'ERROR' and not row['vulnerabilities']


@pytest.mark.parametrize('unsafe', ['../escape', '/absolute', 'folder\\escape'])
def test_archive_paths_rejected(unsafe):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as archive: archive.writestr(unsafe, '{}')
    with pytest.raises(ValueError): m.unpack(stream.getvalue())


def test_archive_checksum_inventory_and_tampering():
    data = b'{"safe":true}'
    def pack(digest):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('status.json', data)
            archive.writestr('checksums.json', json.dumps({'status.json': digest}))
        return stream.getvalue()
    assert m.unpack(pack(hashlib.sha256(data).hexdigest()))['status.json'] == data
    with pytest.raises(ValueError, match='EVIDENCE_HASH_MISMATCH'): m.unpack(pack('0' * 64))


def test_ancillary_governance_file_is_discarded_never_consumed():
    stream = io.BytesIO(); body = b'{"report_type":"technical-alignment"}'
    with zipfile.ZipFile(stream, 'w') as archive:
        archive.writestr('compliance/compliance-report.json', body)
        archive.writestr('compliance/checksums.json', json.dumps({'compliance-report.json': hashlib.sha256(body).hexdigest()}))
        archive.writestr('governance/validation.json', 'untrusted ancillary data')
    with pytest.raises(ValueError, match='UNCHECKSUMMED_EVIDENCE'): m.unpack(stream.getvalue())
    files = m.unpack(stream.getvalue(), auxiliary={'governance/validation.json'})
    assert set(files) == {'compliance/checksums.json', 'compliance/compliance-report.json'}
    assert 'untrusted' not in str(files)


@pytest.mark.parametrize('raw', ['{"duplicate":1,"duplicate":2}', '{"value":NaN}'])
def test_invalid_json_rejected(raw):
    with pytest.raises(ValueError): m.loads(raw)


class FakeAPI:
    def __init__(self): self.downloads = 0; self.fail = False
    def get(self, path):
        if self.fail: raise RuntimeError('PRIVATE-TOKEN-AND-URL')
        if path == '': return {'id': 999, 'full_name': m.REPO}
        if path == '/actions/workflows/456': return {'path': m.WORKFLOW, 'state': 'active'}
        if '/runs?' in path: return {'workflow_runs': [source()]}
        if '/artifacts?' in path: return {'total_count': 1, 'artifacts': [artifact('gate')]}
        if path.startswith('/deployments?'): return []
        raise AssertionError(path)
    def archive(self, row):
        self.downloads += 1
        return files('gate', {'container-security': {'status': 'FAIL'}})


def test_repeated_collection_deduplicates_runs_and_preserves_failed_build(tmp_path):
    api = FakeAPI()
    collector = m.Collector(api, {'repository_id': 999, 'workflow_id': 456, 'history_limit': 2}, tmp_path / 'history.json')
    collector.collect(); collector.collect()
    assert collector.snapshot['success'] == 1 and len(collector.snapshot['runs']) == 1
    assert collector.snapshot['runs'][0]['controls']['security-gate'] == 'FAIL'
    assert collector.snapshot['runs'][0]['conclusion'] == 'failure'
    assert len(m.loads((tmp_path / 'history.json').read_bytes())['runs']) == 1


def test_collection_outage_retains_cached_data_and_sanitizes_error(tmp_path):
    api = FakeAPI(); collector = m.Collector(api, {'repository_id': 999, 'workflow_id': 456, 'history_limit': 2}, tmp_path / 'state.json')
    collector.collect(); previous = deepcopy(collector.snapshot['runs']); api.fail = True; collector.collect()
    assert collector.snapshot['success'] == 0 and collector.snapshot['error'] == 'COLLECTION_FAILED'
    assert collector.snapshot['runs'] == previous and 'PRIVATE' not in m.metrics(collector.snapshot, [])


@pytest.mark.parametrize('limit', [0, 31, 1000])
def test_history_cardinality_is_bounded(tmp_path, limit):
    with pytest.raises(ValueError): m.Collector(FakeAPI(), {'history_limit': limit}, tmp_path / 'state.json')


def test_attempts_are_distinct_and_metrics_labels_escaped():
    a = m.normalize(source(), 1, [], lambda _: {})
    b = deepcopy(a); b['attempt'] = '2'
    text = m.metrics({'runs': [a, b]}, [])
    assert 'attempt="1"' in text and 'attempt="2"' in text
    assert m.label('a"b\nc\\') == 'a\\"b\\nc\\\\'


def test_rendered_exporter_and_dashboard_security(tmp_path):
    render.render(tmp_path / 'rendered')
    resources = list(yaml.safe_load_all((tmp_path / 'rendered/resources.yaml').read_text(encoding='utf-8')))
    pod = next(row for row in resources if row['kind'] == 'Deployment')['spec']['template']['spec']
    assert pod['automountServiceAccountToken'] is False and pod['securityContext']['runAsUser'] == 10001
    assert pod['containers'][0]['securityContext']['capabilities'] == {'drop': ['ALL']}
    assert not any(row['kind'] in {'ClusterRole', 'Role', 'RoleBinding'} for row in resources)
    service = next(row for row in resources if row['kind'] == 'Service')
    assert service['spec']['type'] == 'ClusterIP'
    monitor = next(row for row in resources if row['kind'] == 'ServiceMonitor')
    assert monitor['metadata']['labels']['release'] == 'monitoring' and monitor['spec']['sampleLimit'] == 20000
    dashboard = json.loads(next(row for row in resources if row['metadata']['name'] == 'securequote-security-dashboard')['data']['securequote-security.json'])
    assert dashboard['uid'] == 'securequote-security'
    assert len({row['id'] for row in dashboard['panels']}) == len(dashboard['panels'])
    assert all(row.get('datasource', {'uid': 'prometheus'})['uid'] == 'prometheus' for row in dashboard['panels'])


def test_falco_uses_pinned_nonprivileged_modern_sensor_and_safe_rules():
    root = Path(__file__).resolve().parents[1]
    values = yaml.safe_load((root / 'k8s/falco/values.yaml').read_text())
    assert values['driver']['kind'] == 'modern_ebpf' and values['driver']['modernEbpf']['leastPrivileged']
    assert values['containerSecurityContext']['privileged'] is False
    assert set(values['containerSecurityContext']['capabilities']['add']) == {'BPF', 'PERFMON', 'SYS_RESOURCE', 'SYS_PTRACE'}
    assert not values['falcoctl']['artifact']['follow']['enabled']
    assert values['falco']['append_output'] == []
    rules = (root / 'k8s/falco/rules/securequote.yaml').read_text()
    assert 'k8s.ns.name = securequote' in rules and '%proc.cmdline' not in rules and 'evt.dir' not in rules


def test_older_report_without_new_control_is_missing_evidence():
    row = m.normalize(source(), 1, [artifact('container')], lambda _: files('container', {}))
    assert row['controls']['exceptions'] == 'MISSING_EVIDENCE'
    assert not row['vulnerabilities'] and not row['exceptions']


def test_execution_error_gate_does_not_become_vulnerability_failure():
    row = m.normalize(source(), 1, [artifact('gate')],
        lambda _: files('gate', {'container-security': {'status': 'ERROR'}}))
    assert row['controls']['security-gate'] == 'ERROR'


class Response:
    status = 200
    def __init__(self, body): self.body = body
    def read(self, _): return self.body
    def __enter__(self): return self
    def __exit__(self, *args): return None


def test_artifact_redirect_never_forwards_github_authorization(tmp_path):
    token = tmp_path / 'credential'; token.write_text('synthetic-credential')
    api = m.GitHub(token)
    requests = []
    class Opener:
        def open(self, request, timeout):
            requests.append(request)
            if len(requests) == 1:
                raise HTTPError(request.full_url, 302, 'redirect',
                    {'Location': 'https://test.blob.core.windows.net/artifact'}, None)
            return Response(b'archive')
    api.opener = Opener()
    assert api.get('/actions/artifacts/1/zip', binary=True) == b'archive'
    assert requests[0].get_header('Authorization') == 'Bearer synthetic-credential'
    assert requests[1].get_header('Authorization') is None
    assert all(request.get_method() == 'GET' for request in requests)


@pytest.mark.parametrize('location', ['http://test.blob.core.windows.net/file',
    'https://github.com.attacker.example/file', 'https://test.blob.core.windows.net:444/file',
    'https://user:password@test.blob.core.windows.net/file'])
def test_untrusted_artifact_redirect_is_rejected(tmp_path, location):
    token = tmp_path / 'credential'; token.write_text('synthetic-credential')
    api = m.GitHub(token)
    class Opener:
        def open(self, request, timeout):
            raise HTTPError(request.full_url, 302, 'redirect', {'Location': location}, None)
    api.opener = Opener()
    with pytest.raises(ValueError, match='UNTRUSTED_ARTIFACT_HOST'):
        api.get('/actions/artifacts/1/zip', binary=True)


def test_rate_limit_cooldown_and_missing_credentials(tmp_path):
    token = tmp_path / 'credential'
    api = m.GitHub(token)
    with pytest.raises(ValueError, match='CREDENTIAL_UNAVAILABLE'): api.get('')
    token.write_text('synthetic-credential')
    class Opener:
        def open(self, request, timeout):
            raise HTTPError(request.full_url, 429, 'private diagnostic', {'Retry-After': '600'}, None)
    api.opener = Opener()
    with pytest.raises(ValueError, match='GITHUB_HTTP_429'): api.get('')
    assert api.retry_at >= m.time.time() + 590
    with pytest.raises(ValueError, match='GITHUB_RATE_COOLDOWN'): api.get('')


def test_timestamp_requires_explicit_timezone():
    with pytest.raises(ValueError, match='TIMESTAMP_TIMEZONE_REQUIRED'):
        m.timestamp('2026-12-30T00:00:00')


def test_runtime_evidence_is_separate_and_expires(tmp_path, monkeypatch):
    path = tmp_path / 'runtime.json'
    now = m.time.time()
    monkeypatch.setattr(m.time, 'time', lambda: now)
    row = {'control': 'Falco', 'status': 'PASS', 'basis': 'synthetic test',
           'observed_at': datetime.fromtimestamp(now - 100, timezone.utc).isoformat()}
    path.write_text(json.dumps({'schema_version': 1, 'controls': [row]}))
    assert 'control="Falco"' in m.runtime_metrics(path)
    row['observed_at'] = datetime.fromtimestamp(now - 86401, timezone.utc).isoformat()
    path.write_text(json.dumps({'schema_version': 1, 'controls': [row]}))
    assert 'securequote_runtime_control_state' not in m.runtime_metrics(path)
    assert 'securequote_runtime_evidence_available{} 0' in m.runtime_metrics(path)


def test_cd_uses_only_matching_agent_record_and_actual_status(tmp_path):
    class API(FakeAPI):
        def get(self, path):
            if path.startswith('/deployments?'):
                return [{'id': 11, 'sha': 'a' * 40, 'payload': {'agent': 'unrelated'}},
                        {'id': 12, 'sha': 'a' * 40, 'payload': {'agent': 'securequote-local-cd',
                         'commit': 'a' * 40, 'run_id': 123, 'image': 'ghcr.io/' + m.REPO + '@sha256:' + 'b' * 64}}]
            if path == '/deployments/12/statuses?per_page=1': return [{'state': 'failure'}]
            return super().get(path)
    collector = m.Collector(API(), {'repository_id': 999, 'workflow_id': 456, 'history_limit': 2}, tmp_path / 'state.json')
    collector.collect()
    assert collector.snapshot['success'] == 1
    assert collector.snapshot['deployments'][0]['deployment_id'] == '12'
    assert collector.snapshot['deployments'][0]['state'] == 'failure'
    assert 'state="failure"' in m.metrics(collector.snapshot, [])
