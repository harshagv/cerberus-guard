"""Thin, in-process provider adapter. No proxy, no gateway.

One provider-neutral request/response shape; one small class per provider kind.
Phase 0 ships the interface, a working MockProvider, and stubs for the real
providers. Phase 1 fills the stubs using the official SDKs as optional extras
(`anthropic`, `openai` for every OpenAI-compatible endpoint: Qwen/DashScope,
DeepSeek, GLM, OpenAI, vLLM, Ollama).

Model output is just text and tool-call *proposals*. Executing a tool call is the
control plane's job (governance.ControlPlane.execute), never the adapter's.
"""

from __future__ import annotations

import os
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from .config import ModelConfig, ModelsConfig, ProviderConfig, ToolCalling


class ProviderError(Exception):
    """A provider call failed. `retryable` errors let the gateway try a fallback model."""

    def __init__(self, message: str, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: Mapping[str, Any]


@dataclass(frozen=True)
class Message:
    role: Literal["system", "user", "assistant", "tool"]
    content: str
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: Mapping[str, Any]  # JSON Schema


@dataclass(frozen=True)
class ChatRequest:
    messages: tuple[Message, ...]
    tools: tuple[ToolSpec, ...] = ()
    temperature: float = 0.2
    max_tokens: int | None = None


@dataclass(frozen=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass(frozen=True)
class ChatResponse:
    message: Message
    stop_reason: Literal["end", "tool_use", "max_tokens"]
    model: str
    usage: Usage = field(default_factory=Usage)


class ChatProvider(Protocol):
    def complete(self, model: ModelConfig, request: ChatRequest) -> ChatResponse: ...


def api_key(cfg: ProviderConfig) -> str | None:
    """Read the key at call time; it is never stored on an object or logged."""
    if cfg.api_key_env is None:
        return None
    value = os.environ.get(cfg.api_key_env)
    if not value:
        raise ProviderError(f"environment variable {cfg.api_key_env} is not set")
    return value


class MockProvider:
    """Deterministic provider for tests and offline dry runs."""

    def __init__(self, cfg: ProviderConfig | None = None, script: Iterable[ChatResponse | Message] = ()):
        self.cfg = cfg
        self.script: deque[ChatResponse | Message] = deque(script)
        self.requests: list[ChatRequest] = []

    def complete(self, model: ModelConfig, request: ChatRequest) -> ChatResponse:
        self.requests.append(request)
        if not self.script:
            return ChatResponse(Message("assistant", "[mock] no scripted reply"), "end", model.model)
        nxt = self.script.popleft()
        if isinstance(nxt, ChatResponse):
            return nxt
        return ChatResponse(nxt, "tool_use" if nxt.tool_calls else "end", model.model)


class AnthropicProvider:
    """Anthropic Messages API via the official `anthropic` SDK (Phase 1)."""

    def __init__(self, cfg: ProviderConfig):
        self.cfg = cfg

    def complete(self, model: ModelConfig, request: ChatRequest) -> ChatResponse:
        raise NotImplementedError("AnthropicProvider lands in Phase 1")


class OpenAICompatibleProvider:
    """Any OpenAI-compatible chat-completions endpoint via the official `openai` SDK
    with a custom base_url: Qwen/DashScope, DeepSeek, GLM, OpenAI, vLLM, Ollama (Phase 1)."""

    def __init__(self, cfg: ProviderConfig):
        self.cfg = cfg

    def complete(self, model: ModelConfig, request: ChatRequest) -> ChatResponse:
        raise NotImplementedError("OpenAICompatibleProvider lands in Phase 1")


_KINDS: dict[str, type] = {
    "anthropic": AnthropicProvider,
    "openai_compatible": OpenAICompatibleProvider,
    "mock": MockProvider,
}


def build_provider(cfg: ProviderConfig) -> ChatProvider:
    return _KINDS[cfg.kind](cfg)


class ModelGateway:
    """Routes a role's request to its configured model, falling back on retryable errors."""

    def __init__(self, config: ModelsConfig, providers: Mapping[str, ChatProvider] | None = None):
        self.config = config
        self._providers: dict[str, ChatProvider] = dict(providers or {})

    def _provider(self, name: str) -> ChatProvider:
        if name not in self._providers:
            self._providers[name] = build_provider(self.config.providers[name])
        return self._providers[name]

    def complete(self, role: str, request: ChatRequest) -> ChatResponse:
        if role not in self.config.roles:
            raise KeyError(f"unknown role {role!r}")
        errors: list[str] = []
        for name, model, _ in self.config.for_role(role):
            if request.tools and model.tool_calling is ToolCalling.NONE:
                raise ProviderError(f"role {role!r} model {name!r} is read-only and cannot be given tools")
            try:
                return self._provider(model.provider).complete(model, request)
            except ProviderError as exc:
                errors.append(f"{name}: {exc}")
                if not exc.retryable:
                    break
        raise ProviderError(f"all models failed for role {role!r}: {'; '.join(errors)}")
