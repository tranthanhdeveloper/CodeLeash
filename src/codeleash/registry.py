"""Declarative Tool, Resource, and Prompt registry for CodeLeash."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .config import RootGuard, ServerConfig
from .jobs import JobManager
from .runner import CommandRunner, ProgressFn
from .services import ServiceManager


@dataclass
class ToolContext:
    config: ServerConfig
    guard: RootGuard
    runner: CommandRunner
    services: ServiceManager
    jobs: JobManager | None = None
    req_id: str | int | None = None
    on_progress: ProgressFn | None = None
    on_reload: Callable[..., dict[str, Any]] | None = None
    on_toolsets_change: Callable[..., dict[str, Any]] | None = None
    on_phase_event: Callable[[str], dict[str, Any] | None] | None = None
    client_name: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


ToolHandler = Callable[[dict[str, Any], ToolContext], dict[str, Any]]
ResourceHandler = Callable[[ToolContext], dict[str, Any]]
PromptHandler = Callable[[dict[str, Any]], list[dict[str, Any]]]


_TITLE_ACRONYMS: dict[str, str] = {
    "ci": "CI",
    "gc": "GC",
    "github": "GitHub",
    "mcp": "MCP",
    "pr": "PR",
    "ps": "PS",
    "ui": "UI",
}


def default_tool_title(name: str) -> str:
    """Derive a clean human-readable MCP tool title from a snake_case tool name."""
    parts = [p for p in str(name or "").split("_") if p]
    return " ".join(_TITLE_ACRONYMS.get(p.lower(), p.capitalize()) for p in parts)


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    annotations: dict[str, Any]
    handler: ToolHandler
    title: str = ""
    output_schema: dict[str, Any] | None = None
    category: str = ""

    def to_mcp_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "title": self.title or default_tool_title(self.name),
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": self.annotations,
        }
        if self.output_schema is not None:
            payload["outputSchema"] = self.output_schema
        return payload


@dataclass
class ResourceSpec:
    uri: str
    name: str
    description: str
    mime_type: str
    handler: ResourceHandler

    def to_mcp_dict(self) -> dict[str, Any]:
        return {
            "uri": self.uri,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mime_type,
        }


@dataclass
class PromptSpec:
    name: str
    description: str
    arguments: list[dict[str, Any]]
    handler: PromptHandler

    def to_mcp_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "arguments": self.arguments,
        }


class Registry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}
        self._resources: dict[str, ResourceSpec] = {}
        self._prompts: dict[str, PromptSpec] = {}

    def register_tool(
        self,
        *,
        name: str,
        description: str,
        input_schema: dict[str, Any],
        annotations: dict[str, Any],
        handler: ToolHandler,
        title: str = "",
        output_schema: dict[str, Any] | None = None,
        category: str = "",
    ) -> None:
        if name in self._tools:
            raise ValueError(f"Duplicate tool registration: {name}")
        self._tools[name] = ToolSpec(
            name=name,
            description=description,
            input_schema=input_schema,
            annotations=annotations,
            handler=handler,
            title=title,
            output_schema=output_schema,
            category=category,
        )

    def register_resource(
        self,
        *,
        uri: str,
        name: str,
        description: str,
        mime_type: str = "application/json",
        handler: ResourceHandler,
    ) -> None:
        self._resources[uri] = ResourceSpec(
            uri=uri,
            name=name,
            description=description,
            mime_type=mime_type,
            handler=handler,
        )

    def register_prompt(
        self,
        *,
        name: str,
        description: str,
        arguments: list[dict[str, Any]],
        handler: PromptHandler,
    ) -> None:
        if name in self._prompts:
            raise ValueError(f"Duplicate prompt registration: {name}")
        self._prompts[name] = PromptSpec(
            name=name,
            description=description,
            arguments=arguments,
            handler=handler,
        )

    def list_tools(self, allowed_names: set[str] | frozenset[str] | None = None) -> list[dict[str, Any]]:
        if allowed_names is None:
            return [spec.to_mcp_dict() for spec in self._tools.values()]
        return [spec.to_mcp_dict() for name, spec in self._tools.items() if name in allowed_names]

    def tool_names(self) -> list[str]:
        return list(self._tools.keys())

    def tool_categories(self) -> dict[str, str]:
        return {name: spec.category for name, spec in self._tools.items() if spec.category}

    def get_tool(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def list_resources(self) -> list[dict[str, Any]]:
        return [spec.to_mcp_dict() for spec in self._resources.values()]

    def get_resource(self, uri: str) -> ResourceSpec | None:
        return self._resources.get(uri)

    def list_prompts(self) -> list[dict[str, Any]]:
        return [spec.to_mcp_dict() for spec in self._prompts.values()]

    def get_prompt(self, name: str) -> PromptSpec | None:
        return self._prompts.get(name)
