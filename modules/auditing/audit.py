from core.runner import ModuleResult


class SecurityAudit:
    name = "security_audit"

    @staticmethod
    def run(
        target: str,
        recon_result: ModuleResult,
        vuln_result: ModuleResult,
        risk_findings: list,
    ) -> ModuleResult:

        findings = []

        # --------------------------------------------------
        # TARGET VALIDATION
        # --------------------------------------------------
        if not target:
            findings.append(
                {
                    "type": "audit_error",
                    "severity": "HIGH",
                    "evidence": "Target was empty.",
                }
            )

        # --------------------------------------------------
        # RECONNAISSANCE VALIDATION
        # --------------------------------------------------
        if recon_result.status != "success":
            findings.append(
                {
                    "type": "audit_warning",
                    "severity": "MEDIUM",
                    "evidence": (
                        f"Reconnaissance module returned "
                        f"status: {recon_result.status}"
                    ),
                }
            )

        # --------------------------------------------------
        # VULNERABILITY SCAN VALIDATION
        # --------------------------------------------------
        if vuln_result.status != "success":
            findings.append(
                {
                    "type": "audit_warning",
                    "severity": "MEDIUM",
                    "evidence": (
                        f"Vulnerability assessment returned "
                        f"status: {vuln_result.status}"
                    ),
                }
            )

        # --------------------------------------------------
        # RISK FINDING VALIDATION
        # --------------------------------------------------
        for risk in risk_findings:

            if "severity" not in risk:
                findings.append(
                    {
                        "type": "audit_error",
                        "severity": "MEDIUM",
                        "evidence": (
                            f"Risk finding has no severity: {risk}"
                        ),
                    }
                )

            if "rationale" not in risk:
                findings.append(
                    {
                        "type": "audit_warning",
                        "severity": "LOW",
                        "evidence": (
                            f"Risk finding has no rationale: {risk}"
                        ),
                    }
                )

        # --------------------------------------------------
        # GENERAL CONSISTENCY CHECKS
        # --------------------------------------------------
        if recon_result.status == "success":
            if recon_result.findings is None:
                findings.append(
                    {
                        "type": "audit_error",
                        "severity": "MEDIUM",
                        "evidence": (
                            "Reconnaissance returned no findings "
                            "collection."
                        ),
                    }
                )

        if vuln_result.status == "success":
            if vuln_result.findings is None:
                findings.append(
                    {
                        "type": "audit_error",
                        "severity": "MEDIUM",
                        "evidence": (
                            "Vulnerability assessment returned "
                            "no findings collection."
                        ),
                    }
                )

        # --------------------------------------------------
        # FINAL AUDIT STATUS
        # --------------------------------------------------
        if any(
            finding["severity"] == "HIGH"
            for finding in findings
        ):
            status = "failed"

        elif findings:
            status = "warning"

        else:
            status = "success"

        return ModuleResult(
            module=SecurityAudit.name,
            status=status,
            findings=findings,
            raw_output=(
                f"Audit completed with {len(findings)} "
                f"audit finding(s)."
            ),
        )


if __name__ == "__main__":
    print("Security audit module loaded successfully.")
