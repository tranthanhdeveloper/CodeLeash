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
    client_name: str = ""
    meta: dict[str, Any] = field(default_factory=dict)


ToolHandler = Callable[[dict[str, Any], ToolContext], dict[str, Any]]
ResourceHandler = Callable[[ToolContext], dict[str, Any]]
PromptHandler = Callable[[dict[str, Any]], list[dict[str, Any]]]


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict[str, Any]
    annotations: dict[str, Any]
    handler: ToolHandler

    def to_mcp_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": self.annotations,
        }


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
    ) -> None:
        if name in self._tools:
            raise ValueError(f"Duplicate tool registration: {name}")
        self._tools[name] = ToolSpec(
            name=name,
            description=description,
            input_schema=input_schema,
            annotations=annotations,
            handler=handler,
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

    def list_tools(self) -> list[dict[str, Any]]:
        return [spec.to_mcp_dict() for spec in self._tools.values()]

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
