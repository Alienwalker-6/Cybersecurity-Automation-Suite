from typing import Any


class RiskEngine:
    """
    Classifies security findings into a basic severity level.

    The engine intentionally uses conservative rules:
    informational/reconnaissance evidence is not automatically
    treated as a confirmed vulnerability.
    """

    SEVERITY_ORDER = {
        "INFO": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4,
    }

    @staticmethod
    def classify(finding: dict[str, Any]) -> dict[str, Any]:
        finding_type = str(finding.get("type", "")).lower()
        evidence = str(finding.get("evidence", "")).lower()

        severity = "INFO"
        rationale = "Informational security observation."

        # Confirmed vulnerability indicators
        if "cve-" in evidence or "vulnerable" in evidence:
            severity = "HIGH"
            rationale = "Evidence indicates a potentially confirmed vulnerability."

        # Exposure / enumeration indicators
        elif finding_type == "open_port":
            severity = "LOW"
            rationale = "An externally reachable service was detected."

        elif "potentially interesting folder" in evidence:
            severity = "LOW"
            rationale = "A potentially exposed web directory was discovered; further validation is required."

        elif "server-header" in evidence:
            severity = "LOW"
            rationale = "The HTTP server reveals software/version information."

        # Negative security checks are informational
        elif "couldn't find" in evidence or "could not find" in evidence:
            severity = "INFO"
            rationale = "The security check did not identify the tested vulnerability."

        return {
            **finding,
            "severity": severity,
            "rationale": rationale,
        }

    @classmethod
    def assess(cls, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [cls.classify(finding) for finding in findings]

