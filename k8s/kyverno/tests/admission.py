"""Manual, server-dry-run-only admission checks. Never creates or updates a workload."""

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess

import yaml

from scripts.deploy import DeploymentError, IDENTITY, ISSUER, approved_image, parse_json, validate_signature_payload

FIXTURES = Path(__file__).resolve().parent
PLACEHOLDER = "REPLACE_WITH_APPROVED_DIGEST"
POLICIES = {"require-non-root", "disallow-privileged", "require-image-digest", "restrict-registries", "verify-image-signature"}
ERROR_MESSAGES = {
    "INVALID_APPLICATION_IMAGE": "Supply the exact approved SecureQuote repository@sha256:digest reference.",
    "SIGNATURE_ARTIFACT_REJECTED": "A signature artifact cannot be used as the application image.",
    "SIGNATURE_VERIFICATION_FAILED": "Cosign verification failed; check the trusted identity, issuer, signature availability and network locally.",
    "SIGNATURE_PAYLOAD_INVALID_JSON": "Cosign returned invalid or ambiguous JSON after verification.",
    "SIGNATURE_PAYLOAD_MISMATCH": "Cosign output does not bind every signature to the approved repository and manifest digest.",
    "SECUREQUOTE_DEPLOYMENT_READ_FAILED": "Cannot read the existing SecureQuote Deployment; check context, connectivity and RBAC.",
    "DEPLOYMENT_RESPONSE_INVALID_JSON": "The Deployment read returned invalid or ambiguous JSON.",
    "EXPECTED_EXISTING_SECUREQUOTE_DEPLOYMENT": "An existing securequote/securequote Deployment with resourceVersion is required.",
    "SIGNED_HARDENED_IMAGE_REJECTED": "The positive dry run failed; inspect policy readiness and local admission logs.",
    "EXPECTED_KYVERNO_DENIAL_NOT_PROVEN": "The negative dry run did not prove the expected policy-specific Kyverno denial.",
    "ADMISSION_FIXTURE_INVALID": "A local admission fixture has an unexpected policy identifier.",
    "ADMISSION_FIXTURE_UNAVAILABLE": "Cannot read the trusted local YAML admission fixtures.",
    "COMMAND_TIMEOUT": "A verification or Kubernetes command timed out.",
    "COMMAND_UNAVAILABLE": "A verification or Kubernetes command could not be started.",
    "COMMAND_RESPONSE_TOO_LARGE": "A command response exceeded the configured size limit.",
    "ADMISSION_VALIDATION_FAILED": "Admission validation failed; inspect trusted local configuration without sharing credentials.",
}


class AdmissionError(ValueError):
    """Controlled diagnostic code and optional known policy, never command output."""

    def __init__(self, code: str, policy: str | None = None):
        super().__init__(code)
        self.policy = policy


def failure_report(error: Exception) -> dict:
    code = error.args[0] if isinstance(error, (AdmissionError, DeploymentError)) and error.args else None
    if not isinstance(code, str) or code not in ERROR_MESSAGES:
        code = "ADMISSION_VALIDATION_FAILED"
    report = {"status": "FAIL", "error": code, "message": ERROR_MESSAGES[code]}
    if isinstance(error, AdmissionError) and isinstance(error.policy, str) and error.policy in POLICIES:
        report["policy"] = error.policy
    return report


def rendered_update(live: dict, fixture: dict, image: str) -> dict:
    """Preserve live identity/resourceVersion; replace only the reviewed test spec."""
    image = approved_image(image)
    if live.get("kind") != "Deployment" or live.get("metadata", {}).get("name") != "securequote" \
            or live["metadata"].get("namespace") != "securequote" or not live["metadata"].get("resourceVersion"):
        raise AdmissionError("EXPECTED_EXISTING_SECUREQUOTE_DEPLOYMENT")
    document = deepcopy(live)
    document.pop("status", None)
    spec = json.dumps(fixture["spec"]).replace(PLACEHOLDER, image.split("sha256:")[1])
    document["spec"] = json.loads(spec)
    return document


def require_denial(result: subprocess.CompletedProcess, policy: str) -> None:
    # Same strict evidence contract as scripts.deploy.Kubernetes.admission.
    if policy not in POLICIES:
        raise AdmissionError("ADMISSION_FIXTURE_INVALID")
    message = result.stderr.lower()
    if result.returncode == 0 or not all(token in message for token in (
            "admission webhook", "kyverno", "denied the request", policy)):
        raise AdmissionError("EXPECTED_KYVERNO_DENIAL_NOT_PROVEN", policy)


def validate(image: str, kubeconfig: str, context: str, *, cosign="cosign", kubectl="kubectl",
             runner=subprocess.run) -> dict:
    image = approved_image(image)

    def call(args, body=None):
        try:
            result = runner(args, input=json.dumps(body) if body is not None else None,
                            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=120, check=False)
        except subprocess.TimeoutExpired:
            raise AdmissionError("COMMAND_TIMEOUT") from None
        except OSError:
            raise AdmissionError("COMMAND_UNAVAILABLE") from None
        if len(result.stdout) + len(result.stderr) > 8_000_000:
            raise AdmissionError("COMMAND_RESPONSE_TOO_LARGE")
        return result

    signature = call([cosign, "verify", "--certificate-identity", IDENTITY,
                      "--certificate-oidc-issuer", ISSUER, "--output=json", image])
    if signature.returncode:
        raise AdmissionError("SIGNATURE_VERIFICATION_FAILED")
    try:
        signatures = parse_json(signature.stdout)
    except (ValueError, DeploymentError):
        raise AdmissionError("SIGNATURE_PAYLOAD_INVALID_JSON") from None
    validate_signature_payload(signatures, image, code="SIGNATURE_PAYLOAD_MISMATCH")
    command = [kubectl, "--kubeconfig=" + kubeconfig, "--context=" + context, "--namespace=securequote"]
    current = call(command + ["get", "deployment", "securequote", "-o", "json"])
    if current.returncode:
        raise AdmissionError("SECUREQUOTE_DEPLOYMENT_READ_FAILED")
    try:
        live = parse_json(current.stdout)
    except (ValueError, DeploymentError):
        raise AdmissionError("DEPLOYMENT_RESPONSE_INVALID_JSON") from None
    try:
        positive = yaml.safe_load((FIXTURES / "positive.yaml").read_text(encoding="utf-8"))
        negatives = list(yaml.safe_load_all((FIXTURES / "negative.yaml").read_text(encoding="utf-8")))
    except (OSError, yaml.YAMLError):
        raise AdmissionError("ADMISSION_FIXTURE_UNAVAILABLE") from None
    replace = command + ["replace", "--dry-run=server", "--validate=strict", "-f", "-"]
    if call(replace, rendered_update(live, positive, image)).returncode:
        raise AdmissionError("SIGNED_HARDENED_IMAGE_REJECTED")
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
    except Exception as error:
        print(json.dumps(failure_report(error)))
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
