from core.runner import Runner
from core.risk_engine import RiskEngine
from core.logger import SecurityLogger

from modules.network.network_scan import NetworkScan
from modules.recon.nmap_scan import NmapRecon
from modules.vulnerability.nmap_vuln import NmapVulnerability
from modules.auditing.audit import SecurityAudit
from modules.incident_response.incident_response import IncidentResponse


def main():
    target = input("Enter target IP/hostname: ").strip()

    if not target:
        print("[-] Target cannot be empty.")
        return

    print("\n[+] Starting Cybersecurity Automation Suite")
    print(f"[+] Target: {target}")

    runner = Runner()
    logger = SecurityLogger()

    # --------------------------------------------------
    # NETWORK SCAN
    # --------------------------------------------------
    print("\n[*] Running network scan ...")

    network_result = runner.execute(
        NetworkScan,
        target=target,
    )

    print(
        f"[+] Network scan status: "
        f"{network_result.status}"
    )

    # --------------------------------------------------
    # RECONNAISSANCE
    # --------------------------------------------------
    print("\n[*] Running reconnaissance ...")

    recon_result = runner.execute(
        NmapRecon,
        target=target,
    )

    print(
        f"[+] Recon status: "
        f"{recon_result.status}"
    )

    # --------------------------------------------------
    # VULNERABILITY ASSESSMENT
    # --------------------------------------------------
    print("\n[*] Running vulnerability assessment ...")

    vuln_result = runner.execute(
        NmapVulnerability,
        target=target,
    )

    print(
        f"[+] Vulnerability scan status: "
        f"{vuln_result.status}"
    )

    # --------------------------------------------------
    # INCIDENT RESPONSE
    # --------------------------------------------------
    print("\n[*] Running incident response collection ...")

    incident_result = runner.execute(
        IncidentResponse,
        target=target,
    )

    print(
        f"[+] Incident response status: "
        f"{incident_result.status}"
    )

    # --------------------------------------------------
    # RISK CLASSIFICATION
    # --------------------------------------------------
    print("\n[*] Running risk classification ...")

    risk_findings = []

    for finding in network_result.findings:
        risk_findings.append(
            RiskEngine.classify(finding)
        )

    for finding in recon_result.findings:
        risk_findings.append(
            RiskEngine.classify(finding)
        )

    for finding in vuln_result.findings:
        risk_findings.append(
            RiskEngine.classify(finding)
        )

    for finding in incident_result.findings:
        risk_findings.append(
            RiskEngine.classify(finding)
        )

    # --------------------------------------------------
    # SECURITY AUDIT
    # --------------------------------------------------
    print("\n[*] Running security audit ...")

    audit_result = runner.execute(
        SecurityAudit,
        target=target,
        recon_result=recon_result,
        vuln_result=vuln_result,
        risk_findings=risk_findings,
    )

    print(
        f"[+] Audit status: "
        f"{audit_result.status}"
    )

    # --------------------------------------------------
    # SECURITY ASSESSMENT
    # --------------------------------------------------
    print(
        "\n========== SECURITY ASSESSMENT =========="
    )

    # --------------------------------------------------
    # NETWORK SCAN RESULTS
    # --------------------------------------------------
    print("\n[NETWORK SCAN]")
    print(f"Status: {network_result.status}")

    if network_result.findings:
        for finding in network_result.findings:
            finding_type = finding.get("type")

            if finding_type == "host_resolution":
                print(
                    f"- Host: "
                    f"{finding.get('target')}"
                )

                print(
                    f"  IP Address: "
                    f"{finding.get('ip_address')}"
                )

            elif finding_type == "open_port":
                print(
                    f"- Port "
                    f"{finding.get('port')}/"
                    f"{finding.get('protocol', 'tcp')}: "
                    f"{finding.get('service', 'unknown')}"
                )

    else:
        print("No network findings.")

    # --------------------------------------------------
    # RECONNAISSANCE RESULTS
    # --------------------------------------------------
    print("\n[RECONNAISSANCE]")
    print(f"Status: {recon_result.status}")

    if recon_result.findings:
        for finding in recon_result.findings:
            print(
                f"- Port "
                f"{finding.get('port')}/"
                f"{finding.get('protocol', 'tcp')}: "
                f"{finding.get('service', 'unknown')} "
                f"({finding.get('version', 'unknown')})"
            )

    else:
        print("No structured findings.")

    # --------------------------------------------------
    # VULNERABILITY RESULTS
    # --------------------------------------------------
    print("\n[VULNERABILITY ASSESSMENT]")
    print(f"Status: {vuln_result.status}")

    if vuln_result.findings:
        for finding in vuln_result.findings:
            print(
                f"- "
                f"{finding.get('evidence', finding)}"
            )

    else:
        print("No structured findings.")

    # --------------------------------------------------
    # INCIDENT RESPONSE RESULTS
    # --------------------------------------------------
    print("\n[INCIDENT RESPONSE]")
    print(f"Status: {incident_result.status}")

    if incident_result.findings:
        for finding in incident_result.findings:
            print(
                f"- Type: "
                f"{finding.get('type', 'unknown')}"
            )

            print(
                f"  Severity: "
                f"{finding.get('severity', 'unknown')}"
            )

            print(
                f"  Evidence: "
                f"{finding.get('evidence', 'N/A')}"
            )

    else:
        print("No incident response findings.")

    # --------------------------------------------------
    # RISK RESULTS
    # --------------------------------------------------
    print("\n[RISK ASSESSMENT]")

    if risk_findings:
        for risk in risk_findings:
            print(
                f"- Type: "
                f"{risk.get('type', 'unknown')}"
            )

            print(
                f"  Severity: "
                f"{risk.get('severity', 'unknown')}"
            )

            print(
                f"  Rationale: "
                f"{risk.get('rationale', 'N/A')}"
            )

    else:
        print("No risk findings generated.")

    # --------------------------------------------------
    # SECURITY AUDIT RESULTS
    # --------------------------------------------------
    print("\n[SECURITY AUDIT]")
    print(f"Status: {audit_result.status}")

    if audit_result.findings:
        for finding in audit_result.findings:
            print(
                f"- Severity: "
                f"{finding.get('severity', 'unknown')}"
            )

            print(
                f"  Type: "
                f"{finding.get('type', 'unknown')}"
            )

            print(
                f"  Evidence: "
                f"{finding.get('evidence', 'N/A')}"
            )

    else:
        print("No audit issues detected.")

    # --------------------------------------------------
    # SAVE REPORT
    # --------------------------------------------------
    print("\n[*] Saving assessment report ...")

    report_file = logger.save_report(
        target=target,
        network_result=network_result,
        recon_result=recon_result,
        vuln_result=vuln_result,
        risk_findings=risk_findings,
        audit_result=audit_result,
    )

    print(
        f"[+] Report saved: "
        f"{report_file}"
    )

    print("\n==========================================")


if __name__ == "__main__":
    main()
