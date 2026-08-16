import socket

from core.runner import ModuleResult


class NetworkScan:
    name = "network_scan"

    @staticmethod
    def run(target: str) -> ModuleResult:
        findings = []

        try:
            ip_address = socket.gethostbyname(target)

            findings.append(
                {
                    "type": "host_resolution",
                    "target": target,
                    "ip_address": ip_address,
                }
            )

            common_ports = {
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

            for port, service in common_ports.items():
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

            return ModuleResult(
                module=NetworkScan.name,
                status="success",
                findings=findings,
                raw_output=(
                    f"Resolved {target} to {ip_address}. "
                    f"Checked common TCP ports."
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
                raw_output=f"Network scan failed: {exc}",
            )
