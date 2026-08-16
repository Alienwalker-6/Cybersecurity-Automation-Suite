import json
from datetime import datetime
from pathlib import Path


class SecurityLogger:
    def __init__(self, reports_dir="reports", logs_dir="logs"):
        self.reports_dir = Path(reports_dir)
        self.logs_dir = Path(logs_dir)

        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    def save_report(
        self,
        target,
        recon_result,
        network_result,
        vuln_result,
        risk_findings,
        audit_result,
    ):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        report = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "target": target,

            "reconnaissance": {
                "status": recon_result.status,
                "findings": recon_result.findings,
                "raw_output": recon_result.raw_output,
            },

            "network_scan": {
                "status": network_result.status,
                "findings": network_result.findings,
                "raw_output": network_result.raw_output,
            },

            "vulnerability_assessment": {
                "status": vuln_result.status,
                "findings": vuln_result.findings,
                "raw_output": vuln_result.raw_output,
            },

            "risk_assessment": risk_findings,

            "security_audit": {
                "status": audit_result.status,
                "findings": audit_result.findings,
                "raw_output": audit_result.raw_output,
            },
        }

        report_file = (
            self.reports_dir
            / f"security_report_{timestamp}.json"
        )

        with report_file.open("w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        log_file = self.logs_dir / "assessment.log"

        with log_file.open("a", encoding="utf-8") as file:
            file.write(
                f"[{report['timestamp']}] "
                f"Target={target} "
                f"Recon={recon_result.status} "
                f"Network={network_result.status} "
                f"Vulnerability={vuln_result.status} "
                f"Risks={len(risk_findings)} "
                f"Audit={audit_result.status}\n"
            )

        return report_file
