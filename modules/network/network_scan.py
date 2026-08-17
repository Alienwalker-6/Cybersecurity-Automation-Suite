import socket

from core.runner import ModuleResult


class NetworkScan:
    name = "network_scan"

    # Common TCP ports used for initial discovery
    COMMON_PORTS = {
        21: "ftp",
        22: "ssh",
        23: "telnet",
        25: "smtp",
        53: "dns",
        80: "http",
        110: "pop3",
        143: "imap",
        443: "https",
        3306: "mysql",
        5432: "postgresql",
        6379: "redis",
        8000: "http-alt",
        8080: "http-proxy",
    }

    @staticmethod
    def run(target: str) -> ModuleResult:
        findings = []

        try:
            # --------------------------------------------------
            # HOST RESOLUTION
            # --------------------------------------------------
            ip_address = socket.gethostbyname(target)

            findings.append(
                {
                    "type": "host_resolution",
                    "target": target,
                    "ip_address": ip_address,
                }
            )

            # --------------------------------------------------
            # TCP PORT SCANNING
            # --------------------------------------------------
            for port, service in NetworkScan.COMMON_PORTS.items():
                sock = socket.socket(
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                )

                sock.settimeout(0.5)

                try:
                    result = sock.connect_ex(
                        (ip_address, port)
                    )

                    if result == 0:
                        findings.append(
                            {
                                "type": "open_port",
                                "port": port,
                                "protocol": "tcp",
                                "service": service,
                            }
                        )

                finally:
                    sock.close()

            # --------------------------------------------------
            # RESULT
            # --------------------------------------------------
            open_ports = [
                finding
                for finding in findings
                if finding.get("type") == "open_port"
            ]

            return ModuleResult(
                module=NetworkScan.name,
                status="success",
                findings=findings,
                raw_output=(
                    f"Resolved {target} to {ip_address}. "
                    f"Checked {len(NetworkScan.COMMON_PORTS)} "
                    f"common TCP ports. "
                    f"Found {len(open_ports)} open port(s)."
                ),
            )

        except socket.gaierror:
            return ModuleResult(
                module=NetworkScan.name,
                status="failed",
                findings=[],
                raw_output=(
                    f"Unable to resolve target: {target}"
                ),
            )

        except Exception as exc:
            return ModuleResult(
                module=NetworkScan.name,
                status="failed",
                findings=[],
                raw_output=(
                    f"Network scan failed: {exc}"
                ),
            )
