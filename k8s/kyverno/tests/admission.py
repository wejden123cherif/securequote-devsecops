"""Manual, server-dry-run-only admission checks. Never creates or updates a workload."""

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess

import yaml

from scripts.deploy import IDENTITY, ISSUER, approved_image, validate_signature_payload

FIXTURES = Path(__file__).resolve().parent
PLACEHOLDER = "REPLACE_WITH_APPROVED_DIGEST"


def rendered_update(live: dict, fixture: dict, image: str) -> dict:
    """Preserve live identity/resourceVersion; replace only the reviewed test spec."""
    image = approved_image(image)
    if live.get("kind") != "Deployment" or live.get("metadata", {}).get("name") != "securequote" \
            or live["metadata"].get("namespace") != "securequote" or not live["metadata"].get("resourceVersion"):
        raise ValueError("EXPECTED_EXISTING_SECUREQUOTE_DEPLOYMENT")
    document = deepcopy(live)
    document.pop("status", None)
    spec = json.dumps(fixture["spec"]).replace(PLACEHOLDER, image.split("sha256:")[1])
    document["spec"] = json.loads(spec)
    return document


def require_denial(result: subprocess.CompletedProcess, policy: str) -> None:
    # Same strict evidence contract as scripts.deploy.Kubernetes.admission.
    message = result.stderr.lower()
    if result.returncode == 0 or not all(token in message for token in (
            "admission webhook", "kyverno", "denied the request", policy)):
        raise ValueError("EXPECTED_KYVERNO_DENIAL_NOT_PROVEN: " + policy)


def validate(image: str, kubeconfig: str, context: str, *, cosign="cosign", kubectl="kubectl",
             runner=subprocess.run) -> dict:
    image = approved_image(image)

    def call(args, body=None):
        result = runner(args, input=json.dumps(body) if body is not None else None,
                        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        timeout=120, check=False)
        if len(result.stdout) + len(result.stderr) > 8_000_000:
            raise ValueError("COMMAND_RESPONSE_TOO_LARGE")
        return result

    signature = call([cosign, "verify", "--certificate-identity", IDENTITY,
                      "--certificate-oidc-issuer", ISSUER, "--output=json", image])
    if signature.returncode:
        raise ValueError("SIGNATURE_VERIFICATION_FAILED")
    validate_signature_payload(json.loads(signature.stdout), image)
    command = [kubectl, "--kubeconfig=" + kubeconfig, "--context=" + context, "--namespace=securequote"]
    current = call(command + ["get", "deployment", "securequote", "-o", "json"])
    if current.returncode:
        raise ValueError("SECUREQUOTE_DEPLOYMENT_READ_FAILED")
    live = json.loads(current.stdout)
    positive = yaml.safe_load((FIXTURES / "positive.yaml").read_text(encoding="utf-8"))
    negatives = list(yaml.safe_load_all((FIXTURES / "negative.yaml").read_text(encoding="utf-8")))
    replace = command + ["replace", "--dry-run=server", "--validate=strict", "-f", "-"]
    if call(replace, rendered_update(live, positive, image)).returncode:
        raise ValueError("SIGNED_HARDENED_IMAGE_REJECTED")
    checks = [{"case": "signed-hardened-image", "result": "PASS"}]
    for fixture in negatives:
        policy = fixture["metadata"]["annotations"]["securequote.dev/expected-policy"]
        require_denial(call(replace, rendered_update(live, fixture, image)), policy)
        checks.append({"case": fixture["metadata"]["name"], "policy": policy, "result": "PASS"})
    return {"timestamp": datetime.now(timezone.utc).isoformat(), "image": image,
            "context": context, "namespace": "securequote", "mode": "SERVER_DRY_RUN_ONLY", "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Exact digest reference from approved CI release evidence")
    parser.add_argument("--kubeconfig", required=True)
    parser.add_argument("--context", required=True)
    parser.add_argument("--cosign", default="cosign")
    parser.add_argument("--kubectl", default="kubectl")
    args = parser.parse_args()
    try:
        result = validate(args.image, args.kubeconfig, args.context, cosign=args.cosign, kubectl=args.kubectl)
    except (ValueError, RuntimeError, KeyError, OSError, subprocess.SubprocessError):
        print(json.dumps({"status": "FAIL", "message": "Admission validation failed; inspect trusted local configuration and policy readiness."}))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
