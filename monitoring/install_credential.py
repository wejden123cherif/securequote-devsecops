"""Provision only the dedicated read-only metrics credential, without printing it."""
import argparse
import base64
import json
import os
from pathlib import Path
import stat
import subprocess


def install(path):
    path = Path(path).resolve(strict=True)
    root = Path(__file__).resolve().parents[1]
    metadata = path.stat()
    if (path.is_relative_to(root) or path.is_relative_to(Path('/etc/securequote-cd'))
            or not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077
            or metadata.st_uid != os.geteuid()):
        raise ValueError('A private owner-only file outside Git and CD credentials is required')
    token = path.read_bytes().strip()
    if not token or b'\n' in token or b'\r' in token or len(token) > 1000:
        raise ValueError('Invalid credential file')
    document = {'apiVersion': 'v1', 'kind': 'Secret', 'metadata': {
        'name': 'security-metrics-github', 'namespace': 'securequote-observability',
        'labels': {'app.kubernetes.io/name': 'securequote-security-exporter'}},
        'type': 'Opaque', 'data': {'token': base64.b64encode(token).decode()}}
    result = subprocess.run(['kubectl', 'apply', '-f', '-'], input=json.dumps(document), text=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    if result.returncode: raise ValueError('Credential installation failed; inspect namespace access privately')
    print('Dedicated metrics credential installed. Token contents were not printed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--token-file', type=Path, required=True)
    args = parser.parse_args()
    try: install(args.token_file)
    except Exception:
        raise SystemExit('Credential provisioning failed. Verify private file permissions/path and namespace access.') from None
