import re
import subprocess

from core.runner import ModuleResult


class NmapRecon:
    name = "nmap_recon"

    @staticmethod
    def run(target: str) -> ModuleResult:
        command = [
            "nmap",
            "-sV",
            "--open",
            target,
        ]

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )

            output = completed.stdout.strip()
            findings = []

            for line in output.splitlines():
                match = re.match(
                    r"^(\d+)/(\w+)\s+open\s+(\S+)(?:\s+(.*))?$",
                    line.strip(),
                )

                if match:
                    port, protocol, service, version = match.groups()

                    findings.append(
                        {
                            "type": "open_port",
                            "port": int(port),
                            "protocol": protocol,
                            "service": service,
                            "version": version or "unknown",
                        }
                    )

            return ModuleResult(
                module=NmapRecon.name,
                status="success" if completed.returncode == 0 else "failed",
                findings=findings,
                raw_output=output,
            )

        except subprocess.TimeoutExpired:
            return ModuleResult(
                module=NmapRecon.name,
                status="timeout",
                findings=[],
                raw_output="Nmap scan exceeded the 120 second timeout.",
            )

        except FileNotFoundError:
            return ModuleResult(
                module=NmapRecon.name,
                status="failed",
                findings=[],
                raw_output="Nmap was not found on the system.",
            )
