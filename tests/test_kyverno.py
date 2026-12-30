"""Policy configuration and manual dry-run helper contracts; not live admission proof."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

from k8s.kyverno.tests import admission
from scripts import deploy

ROOT = Path(__file__).resolve().parents[1]
POLICIES = ROOT / "k8s/kyverno/policies"
IMAGE = deploy.REGISTRY + "@sha256:" + "a" * 64  # Synthetic unit fixture only.
NAMES = {"require-non-root", "disallow-privileged", "require-image-digest", "restrict-registries", "verify-image-signature"}


def fixture(name="positive.yaml"):
    return yaml.safe_load((admission.FIXTURES / name).read_text(encoding="utf-8"))


def live():
    doc = fixture()
    doc["metadata"].update(name="securequote", resourceVersion="12", uid="synthetic-uid")
    doc["status"] = {"readyReplicas": 2}
    return doc


def completed(code=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], code, stdout, stderr)


def test_exact_scoped_deny_policy_contract():
    policies = [yaml.safe_load(p.read_text(encoding="utf-8")) for p in POLICIES.glob("*.yaml")]
    assert {p["metadata"]["name"] for p in policies} == NAMES
    for policy in policies:
        assert policy["apiVersion"] == "policies.kyverno.io/v1"
        assert policy["metadata"]["namespace"] == "securequote"
        assert policy["kind"] in {"NamespacedValidatingPolicy", "NamespacedImageValidatingPolicy"}
        spec = policy["spec"]
        assert spec["failurePolicy"] == "Fail" and spec["validationActions"] == ["Deny"]
        assert spec["evaluation"] == {"admission": {"enabled": True}, "background": {"enabled": False}}
        assert spec["matchConstraints"]["namespaceSelector"]["matchLabels"] == {"kubernetes.io/metadata.name": "securequote"}
        rules = spec["matchConstraints"]["resourceRules"]
        assert all(r["operations"] == ["CREATE", "UPDATE"] for r in rules)
        assert {"deployments", "pods", "pods/ephemeralcontainers"} <= {x for r in rules for x in r["resources"]}
        assert policy["metadata"]["name"] in spec["validations"][0]["message"]


def test_signature_trust_and_no_mutable_tag_conversion():
    spec = yaml.safe_load((POLICIES / "verify-image-signature.yaml").read_text())["spec"]
    assert spec["validationConfigurations"] == {"mutateDigest": False, "required": True, "verifyDigest": True}
    cosign = spec["attestors"][0]["cosign"]
    assert cosign["keyless"]["identities"] == [{"subject": deploy.IDENTITY, "issuer": deploy.ISSUER}]
    assert cosign["ctlog"] == {"url": "https://rekor.sigstore.dev", "insecureIgnoreTlog": False, "insecureIgnoreSCT": False}
    assert "credentials" not in spec
    assert "verifyImageSignatures" in spec["validations"][0]["expression"]


def test_values_preserve_webhook_denials_and_isolate_namespace():
    values = yaml.safe_load((ROOT / "k8s/kyverno/values.yaml").read_text())
    assert values["config"]["webhooks"]["namespaceSelector"]["matchLabels"] == {"kubernetes.io/metadata.name": "securequote"}
    assert values["features"]["forceFailurePolicyIgnore"]["enabled"] is False
    assert values["features"]["generateValidatingAdmissionPolicy"]["enabled"] is False
    assert values["admissionController"]["replicas"] == 1


def test_render_preserves_identity_and_never_replaces_signature_canary():
    current = live()
    result = admission.rendered_update(current, fixture(), IMAGE)
    assert result["metadata"] == current["metadata"]
    assert result["spec"]["template"]["spec"]["containers"][0]["image"] == IMAGE
    assert "status" not in result and "status" in current
    negatives = list(yaml.safe_load_all((admission.FIXTURES / "negative.yaml").read_text()))
    bad = next(d for d in negatives if d["metadata"]["name"] == "missing-signature")
    rendered = admission.rendered_update(current, bad, IMAGE)
    assert rendered["spec"]["template"]["spec"]["containers"][0]["image"] == deploy.REGISTRY + "@sha256:" + "0" * 64


def test_init_negative_is_valid_except_for_its_security_setting():
    negatives = list(yaml.safe_load_all((admission.FIXTURES / "negative.yaml").read_text()))
    document = next(d for d in negatives if d["metadata"]["name"] == "init-root")
    container = document["spec"]["template"]["spec"]["initContainers"][0]
    # Ordinary init containers cannot have these probes/lifecycle fields: a generic
    # API validation failure would not prove Kyverno's intended rejection.
    assert not {"livenessProbe", "readinessProbe", "startupProbe", "lifecycle"} & container.keys()
    assert container["securityContext"]["runAsUser"] == 0


@pytest.mark.parametrize("change", ["name", "namespace", "resourceVersion"])
def test_render_rejects_wrong_live_target(change):
    current = live()
    current["metadata"].pop(change)
    with pytest.raises(ValueError, match="EXPECTED_EXISTING"):
        admission.rendered_update(current, fixture(), IMAGE)


@pytest.mark.parametrize("code,message", [
    (0, ""), (1, "Forbidden"), (1, "webhook connection refused"),
    (1, 'admission webhook "podsecurity" denied the request require-non-root'),
    (1, 'admission webhook "kyverno" denied the request disallow-privileged'),
])
def test_errors_or_wrong_denials_do_not_prove_policy(code, message):
    with pytest.raises(ValueError, match="NOT_PROVEN"):
        admission.require_denial(completed(code, stderr=message), "require-non-root")


@pytest.mark.parametrize("reference", ["bare", "immutable"])
def test_live_helper_uses_only_reads_and_server_dry_run_updates(reference):
    calls = []
    negatives = list(yaml.safe_load_all((admission.FIXTURES / "negative.yaml").read_text()))
    def runner(args, **kwargs):
        calls.append((args, kwargs))
        if args[0] == "cosign":
            identity = deploy.REGISTRY if reference == "bare" else IMAGE
            return completed(stdout=json.dumps([{"critical": {"identity": {"docker-reference": identity},
                "image": {"docker-manifest-digest": IMAGE.split("@")[1]}}}]))
        if "get" in args:
            return completed(stdout=json.dumps(live()))
        count = len([a for a, _ in calls if "replace" in a])
        if count == 1:
            return completed()
        policy = negatives[count - 2]["metadata"]["annotations"]["securequote.dev/expected-policy"]
        return completed(1, stderr='admission webhook "kyverno" denied the request: ' + policy)
    result = admission.validate(IMAGE, "trusted-kubeconfig", "minikube", runner=runner)
    assert len(result["checks"]) == 11 and result["mode"] == "SERVER_DRY_RUN_ONLY"
    assert calls[0][0] == ["cosign", "verify", "--certificate-identity", deploy.IDENTITY,
                          "--certificate-oidc-issuer", deploy.ISSUER, "--output=json", IMAGE]
    for args, kwargs in calls[2:]:
        assert args[-5:] == ["replace", "--dry-run=server", "--validate=strict", "-f", "-"]
        assert json.loads(kwargs["input"])["metadata"]["name"] == "securequote"


def test_bad_signature_stops_before_any_kubernetes_call():
    calls = []
    def runner(args, **kwargs):
        calls.append(args)
        return completed(1, stderr="synthetic credential must never be printed")
    with pytest.raises(ValueError, match="SIGNATURE_VERIFICATION_FAILED"):
        admission.validate(IMAGE, "config", "context", runner=runner)
    assert len(calls) == 1


@pytest.mark.parametrize("payload,code", [
    ("not json: PRIVATE-SCANNER-OUTPUT", "SIGNATURE_PAYLOAD_INVALID_JSON"),
    ('{"duplicate": 1, "duplicate": 2}', "SIGNATURE_PAYLOAD_INVALID_JSON"),
    ("[]", "SIGNATURE_PAYLOAD_MISMATCH"),
    ('[{"critical": null}]', "SIGNATURE_PAYLOAD_MISMATCH"),
])
def test_helper_reports_payload_errors_before_kubernetes(payload, code):
    calls = []
    def runner(args, **kwargs):
        calls.append(args)
        return completed(stdout=payload)
    with pytest.raises((admission.AdmissionError, deploy.DeploymentError), match=code):
        admission.validate(IMAGE, "config", "context", runner=runner)
    assert len(calls) == 1


@pytest.mark.parametrize("error,code", [
    (subprocess.TimeoutExpired(["cosign", "PRIVATE-CREDENTIAL"], 120, output="PRIVATE-OUTPUT"), "COMMAND_TIMEOUT"),
    (OSError("PRIVATE-PATH"), "COMMAND_UNAVAILABLE"),
])
def test_helper_command_errors_use_sanitized_codes(error, code):
    def runner(args, **kwargs):
        raise error
    with pytest.raises(admission.AdmissionError, match="^" + code + "$") as caught:
        admission.validate(IMAGE, "config", "context", runner=runner)
    assert "PRIVATE" not in json.dumps(admission.failure_report(caught.value))


@pytest.mark.parametrize("error,code,policy", [
    (admission.AdmissionError("SIGNATURE_VERIFICATION_FAILED"), "SIGNATURE_VERIFICATION_FAILED", None),
    (deploy.DeploymentError("SIGNATURE_PAYLOAD_MISMATCH"), "SIGNATURE_PAYLOAD_MISMATCH", None),
    (deploy.DeploymentError("INVALID_APPLICATION_IMAGE"), "INVALID_APPLICATION_IMAGE", None),
    (admission.AdmissionError("SIGNED_HARDENED_IMAGE_REJECTED"), "SIGNED_HARDENED_IMAGE_REJECTED", None),
    (admission.AdmissionError("EXPECTED_KYVERNO_DENIAL_NOT_PROVEN", "require-non-root"), "EXPECTED_KYVERNO_DENIAL_NOT_PROVEN", "require-non-root"),
    (admission.AdmissionError("EXPECTED_KYVERNO_DENIAL_NOT_PROVEN", "PRIVATE-CREDENTIAL"), "EXPECTED_KYVERNO_DENIAL_NOT_PROVEN", None),
    (admission.AdmissionError("PRIVATE-CREDENTIAL"), "ADMISSION_VALIDATION_FAILED", None),
    (deploy.DeploymentError("PRIVATE-CREDENTIAL"), "ADMISSION_VALIDATION_FAILED", None),
    (ValueError("PRIVATE-CREDENTIAL"), "ADMISSION_VALIDATION_FAILED", None),
    (KeyError("PRIVATE-CREDENTIAL"), "ADMISSION_VALIDATION_FAILED", None),
])
def test_cli_diagnostics_only_expose_allowlisted_codes(monkeypatch, capsys, error, code, policy):
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(admission, "validate", fail)
    monkeypatch.setattr(sys, "argv", ["admission", "--image", IMAGE,
        "--kubeconfig", "PRIVATE-CONFIG-PATH", "--context", "PRIVATE-CONTEXT"])
    assert admission.main() == 1
    captured = capsys.readouterr()
    assert "PRIVATE" not in captured.out + captured.err
    report = json.loads(captured.out)
    assert report == {"status": "FAIL", "error": code, "message": admission.ERROR_MESSAGES[code],
                      **({"policy": policy} if policy else {})}


def test_five_fixtures_match_the_unchanged_agents_real_canaries(tmp_path):
    recorded = []
    def runner(args, **kwargs):
        doc = json.loads(kwargs["input"])
        recorded.append(doc)
        names = ["require-non-root", "disallow-privileged", "require-image-digest", "restrict-registries", "verify-image-signature"]
        return completed() if len(recorded) == 6 else completed(1, stderr='admission webhook "kyverno" denied the request: ' + names[len(recorded)-1])
    config = deploy.Config(1, 1, tmp_path, tmp_path, tmp_path / "config")
    base = admission.rendered_update(live(), fixture(), IMAGE)
    deploy.Kubernetes(config, runner=runner).admission(base)
    fixtures = list(yaml.safe_load_all((admission.FIXTURES / "negative.yaml").read_text()))
    names = ["root", "privileged", "mutable-tag", "untrusted-image", "missing-signature"]
    for index, name in enumerate(names):
        candidate = next(f for f in fixtures if f["metadata"]["name"] == name)
        actual = admission.rendered_update(live(), candidate, IMAGE)
        assert actual["spec"] == recorded[index]["spec"]
