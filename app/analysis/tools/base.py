from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class ToolResult:
    ok: bool
    summary: str
    data: dict | None = None


class Tool(ABC):
    name: str
    description: str
    parameters: dict

    @abstractmethod
    def run(self, client_id: str, **kwargs) -> ToolResult: ...


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def all(self) -> list[Tool]:
        return list(self._tools.values())

    def catalog_for_prompt(self) -> str:
        lines = []
        for t in self._tools.values():
            params = ", ".join(f"{k} ({v})" for k, v in t.parameters.items())
            lines.append(
                f"- {t.name}: {t.description}\n    Paramètres: {params or 'aucun'}"
            )
        return "\n".join(lines)
