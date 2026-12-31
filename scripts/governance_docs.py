"""Render catalog-derived documentation; mappings remain in controls.yml."""

import argparse
from pathlib import Path

from scripts.reporting import table
from scripts.validate_governance import ROOT, load_yaml, validate

START, END = "<!-- governance-catalog:start -->", "<!-- governance-catalog:end -->"


def tables(root: Path) -> dict[str, str]:
    catalog = load_yaml(root / "security/controls.yml")
    risks = load_yaml(root / "security/risk-register.yml")["risks"]
    controls = catalog["controls"]
    return {
        "docs/compliance.md": table(["ID / objective", "Risks / policies", "Mechanism", "ISO (provisional exact references)", "DORA", "Correspondence", "Enforcement", "Role", "Evidence", "Verification", "Implementation", "Latest observed", "Gaps"], [
            [c["id"] + ": " + c["objective"], ", ".join(c["risk_ids"] + c["policy_ids"]), c["mechanism"], ", ".join(c["iso"]),
             ", ".join(c["dora"]), c["description"] + "; supporting technical evidence only", c["enforcement"], c["owner"],
             "; ".join(c["expected_evidence"]), c["validation"], c["implementation_status"],
             "NOT_RUN: no current hosted execution verified in this change", c["limitations"]] for c in controls]),
        "docs/security-policy.md": table(["Policy / name", "Objective", "Scope", "Requirement", "Enforcement", "Behavior", "Role", "Evidence", "Review", "Exceptions", "ISO", "DORA"], [
            [p["id"] + ": " + p["name"], p["objective"], p["scope"], p["requirement"], p["enforcement"], p["behavior"], p["owner"],
             p["evidence"], p["review_frequency"], p["exception_rules"], ", ".join(p["iso"]), ", ".join(p["dora"])] for p in catalog["policies"]]),
        "docs/statement-of-applicability.md": table(["ISO Annex A identifier", "Objective", "Applicability / inclusion", "Implementation", "Mechanism", "Evidence", "Remaining gaps"], [
            [", ".join(a for a in c["iso"] if a.startswith("A.")), c["objective"], "Selected for " + ", ".join(c["risk_ids"]),
             c["implementation_status"], c["mechanism"], "; ".join(c["expected_evidence"]), c["limitations"]]
            for c in controls if any(a.startswith("A.") for a in c["iso"])]),
        "docs/risk-management.md": table(["Risk", "Asset / scenario", "Inherent", "Residual (modeled)", "Owner", "Treatment / state", "Review"], [
            [r["id"], r["asset"] + ": " + r["threat_scenario"], r["inherent_score"], r["residual_score"], r["owner"],
             r["treatment"] + " / " + r["treatment_status"], r["review_on"]] for r in risks]),
        "README.md": table(["Control", "ISO/IEC 27001 Annex A / related clauses", "DORA", "Evidence / boundary"], [
            [c["id"] + " " + c["name"], ", ".join(c["iso"]), ", ".join(c["dora"]),
             "; ".join(c["expected_evidence"]) + "; " + c["implementation_status"]] for c in controls if c["id"] in {
                 "CTL-001", "CTL-002", "CTL-004", "CTL-010", "CTL-011", "CTL-012",
                 "CTL-013", "CTL-014", "CTL-016", "CTL-017"}]),
    }


def synchronize(root: Path, *, check: bool = False) -> None:
    validate(root)
    for name, content in tables(root).items():
        path = root / name
        original = path.read_text(encoding="utf-8")
        if original.count(START) != 1 or original.count(END) != 1:
            raise ValueError("Missing or duplicate generated table markers: " + name)
        before, rest = original.split(START)
        _, after = rest.split(END)
        rendered = before + START + "\n\n" + content + "\n\n" + END + after
        if check:
            if original != rendered:
                raise ValueError("Stale governance table: " + name)
        else:
            path.write_text(rendered, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    synchronize(ROOT, check=args.check)
