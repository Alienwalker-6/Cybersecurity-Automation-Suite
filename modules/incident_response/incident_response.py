import subprocess

from core.runner import ModuleResult


class IncidentResponse:
    name = "incident_response"

    @staticmethod
    def run(target: str) -> ModuleResult:
        findings = []

        try:
            commands = [
                ["who", "-H"],
                ["last", "-n", "5"],
            ]

            outputs = []

            for command in commands:
                completed = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )

                output = completed.stdout.strip()

                if output:
                    outputs.append(
                        f"$ {' '.join(command)}\n{output}"
                    )

            if not outputs:
                findings.append(
                    {
                        "type": "incident_response",
                        "severity": "INFO",
                        "evidence": "No recent user/session activity detected.",
                    }
                )
            else:
                findings.append(
                    {
                        "type": "incident_response",
                        "severity": "INFO",
                        "evidence": "Recent system login/session activity collected.",
                    }
                )

            return ModuleResult(
                module=IncidentResponse.name,
                status="success",
                findings=findings,
                raw_output="\n\n".join(outputs),
            )

        except subprocess.TimeoutExpired:
            return ModuleResult(
                module=IncidentResponse.name,
                status="timeout",
                findings=[],
                raw_output="Incident response collection timed out.",
            )

        except Exception as exc:
            return ModuleResult(
                module=IncidentResponse.name,
                status="failed",
                findings=[],
                raw_output=f"Incident response failed: {exc}",
            )
