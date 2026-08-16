from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class ModuleResult:
    module: str
    status: str
    timestamp: str = field(
        default_factory=lambda: datetime.now().isoformat(timespec="seconds")
    )
    findings: list[dict[str, Any]] = field(default_factory=list)
    raw_output: str = ""


class Runner:
    def __init__(self):
        self.results: list[ModuleResult] = []

    def execute(self, module, **kwargs) -> ModuleResult:
        result = module.run(**kwargs)
        self.results.append(result)
        return result
