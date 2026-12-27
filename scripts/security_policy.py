"""Pure, fail-closed validation of scanner evidence; no network or subprocesses."""

import json
import hashlib
from functools import lru_cache
from pathlib import Path
from typing import Any

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")


class ReportError(ValueError):
    """A scan did not produce trustworthy, complete-enough evidence."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ReportError(message)


def load_json(path: Path) -> Any:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        data = {}
        for key, value in pairs:
            if key in data:
                raise ReportError("Duplicate JSON key")
            data[key] = value
        return data

    def reject_constant(value: str) -> None:
        raise ReportError("Non-finite JSON number")

    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (OSError, ValueError) as error:
        raise ReportError(f"Missing or malformed JSON: {path.name}") from error


def successful(exit_code: int) -> None:
    require(type(exit_code) is int and exit_code == 0, "Scanner execution failed")


def severity_counts() -> dict[str, int]:
    return dict.fromkeys(SEVERITIES, 0)


def trivy_policy(report: Any, exit_code: int, image_id: str) -> dict[str, Any]:
    successful(exit_code)
    require(isinstance(report, dict), "Trivy report must be an object")
    require(report.get("SchemaVersion") == 2, "Unsupported Trivy schema")
    require(report.get("ArtifactType") == "container_image", "Expected image scan")
    require(isinstance(report.get("Metadata"), dict) and report["Metadata"].get("ImageID") == image_id, "Trivy image ID mismatch")
    results = report.get("Results")
    require(isinstance(results, list) and bool(results), "Missing Trivy results")
    counts = severity_counts()
    fixable = 0
    for result in results:
        require(isinstance(result, dict), "Invalid Trivy result")
        require(bool(result.get("Target")) and bool(result.get("Type")), "Incomplete Trivy target")
        vulnerabilities = result.get("Vulnerabilities", [])
        require(isinstance(vulnerabilities, list), "Invalid vulnerability list")
        for finding in vulnerabilities:
            require(isinstance(finding, dict), "Invalid vulnerability entry")
            require(isinstance(finding.get("VulnerabilityID"), str) and bool(finding["VulnerabilityID"])
                    and isinstance(finding.get("PkgName"), str) and bool(finding["PkgName"]), "Incomplete vulnerability")
            severity = finding.get("Severity")
            require(isinstance(severity, str) and severity in counts, "Missing or unknown severity")
            fixed = finding.get("FixedVersion", "")
            require(isinstance(fixed, str), "Invalid fixed-version information")
            counts[severity] += 1
            if severity == "CRITICAL" and fixed.strip():
                fixable += 1
    return {
        "status": "FAIL" if fixable else "PASS",
        "counts": counts,
        "fixable_critical": fixable,
        "unfixed_critical": counts["CRITICAL"] - fixable,
    }


def gitleaks_policy(report: Any, exit_code: int) -> dict[str, Any]:
    require(exit_code in (0, 10), "Gitleaks execution failed")
    require(isinstance(report, list), "Invalid Gitleaks report")
    for finding in report:
        require(isinstance(finding, dict) and bool(finding.get("RuleID")), "Invalid secret finding")
        require(finding.get("Secret") == "REDACTED" and finding.get("Match") == "REDACTED", "Unredacted secret evidence")
    require(exit_code != 10 or bool(report), "Gitleaks findings exit without findings")
    return {"status": "FAIL" if report else "PASS", "secret_count": len(report)}


def sbom_policy(report: Any, exit_code: int) -> dict[str, Any]:
    successful(exit_code)
    require(isinstance(report, dict) and report.get("bomFormat") == "CycloneDX", "Not a CycloneDX BOM")
    version = report.get("specVersion")
    require(isinstance(version, str) and version in {"1.6", "1.7"}, "Unsupported CycloneDX version")
    from jsonschema.exceptions import ValidationError
    try:
        sbom_validator(version).validate(report)
    except ValidationError as error:
        raise ReportError("SBOM failed official CycloneDX JSON Schema validation") from error
    require(isinstance(report.get("version"), int) and report["version"] >= 1, "Missing BOM version")
    components = report.get("components")
    require(isinstance(components, list) and bool(components), "Missing SBOM components")
    refs = set()
    names = set()
    ecosystems = set()
    for component in components:
        require(isinstance(component, dict), "Invalid SBOM component")
        require(bool(component.get("name")) and bool(component.get("type")), "Incomplete component")
        ref = component.get("bom-ref")
        require(isinstance(ref, str) and bool(ref) and ref not in refs, "Missing or duplicate component reference")
        refs.add(ref)
        names.add(component["name"].lower())
        purl = component.get("purl", "")
        require(isinstance(purl, str), "Invalid package URL")
        if purl.startswith("pkg:deb/"):
            ecosystems.add("os")
        if purl.startswith("pkg:pypi/"):
            ecosystems.add("python")
    require({"fastapi", "uvicorn", "pydantic"} <= names, "Missing expected application packages")
    require(ecosystems == {"os", "python"}, "Expected OS and Python package inventories")
    return {"status": "PASS", "component_count": len(components), "spec_version": report["specVersion"]}


@lru_cache(maxsize=2)
def sbom_validator(version: str) -> Any:
    """Validate offline against vendored, checksummed official schemas."""
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource
    root = Path(__file__).resolve().parent.parent
    pins = load_json(root / "security/tools.json")["cyclonedx_schemas"]["sha256"]
    registry = Registry()
    schemas = {}
    for name, checksum in pins.items():
        payload = (root / "security/schemas" / name).read_bytes()
        require(hashlib.sha256(payload).hexdigest() == checksum, "Schema checksum mismatch")
        schema = json.loads(payload)
        schemas[name] = schema
        resource = Resource.from_contents(schema)
        for base in ("http://cyclonedx.org/schema/", "https://cyclonedx.org/schema/"):
            registry = registry.with_resource(base + name, resource)
    # No retrieve callback: external schema references cannot trigger HTTP requests.
    return Draft7Validator(schemas[f"bom-{version}.schema.json"], registry=registry)


def grype_policy(report: Any, exit_code: int) -> dict[str, Any]:
    successful(exit_code)
    require(isinstance(report, dict) and isinstance(report.get("matches"), list), "Missing Grype matches")
    require(isinstance(report.get("descriptor"), dict) and report["descriptor"].get("name") == "grype", "Missing Grype descriptor")
    require(isinstance(report.get("source"), dict) and bool(report["source"].get("type")), "Missing Grype source")
    counts = {**severity_counts(), "NEGLIGIBLE": 0}
    for match in report["matches"]:
        require(isinstance(match, dict) and isinstance(match.get("vulnerability"), dict), "Invalid Grype match")
        vulnerability = match["vulnerability"]
        require(bool(vulnerability.get("id")) and isinstance(match.get("artifact"), dict)
                and bool(match["artifact"].get("name")), "Incomplete Grype finding")
        severity = str(vulnerability.get("severity", "")).upper()
        require(severity in counts, "Missing Grype severity")
        counts[severity] += 1
    return {"status": "INFORMATIONAL" if report["matches"] else "PASS", "counts": counts}


def static_policy(tool: str, report: Any, exit_code: int) -> dict[str, Any]:
    require(exit_code in (0, 1), f"{tool} execution failed")
    if tool == "semgrep":
        require(isinstance(report, dict), "Invalid Semgrep report")
        require(report.get("errors") == [], "Semgrep reported scan errors")
        findings = report.get("results")
    else:
        findings = report
    require(isinstance(findings, list), f"Invalid {tool} findings")
    for finding in findings:
        require(isinstance(finding, dict), f"Invalid {tool} finding")
        keys = ("check_id", "path") if tool == "semgrep" else ("code", "level")
        require(all(isinstance(finding.get(key), str) and finding[key] for key in keys), f"Incomplete {tool} finding")
    require(exit_code != 1 or bool(findings), "Findings exit without findings")
    return {"status": "INFORMATIONAL" if findings else "PASS", "finding_count": len(findings)}
