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

import json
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


def _require(module: str, extra: str):
    """Import an optional provider SDK, or raise a clear, retryable-free ProviderError."""
    try:
        return __import__(module)
    except ImportError as exc:
        raise ProviderError(
            f"the {module!r} SDK is not installed; run `pip install 'cerberus-warden[{extra}]'`"
        ) from exc


def _retryable(exc: Exception) -> bool:
    status = getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)
    if isinstance(status, int):
        return status == 429 or status >= 500
    name = type(exc).__name__.lower()
    return any(s in name for s in ("timeout", "connection", "ratelimit", "apiconnection", "internalserver"))


class AnthropicProvider:
    """Anthropic Messages API via the official `anthropic` SDK."""

    def __init__(self, cfg: ProviderConfig):
        self.cfg = cfg
        self._client = None

    def _client_for(self):
        if self._client is None:
            anthropic = _require("anthropic", "anthropic")
            kwargs: dict[str, Any] = {"api_key": api_key(self.cfg), "timeout": self.cfg.timeout_seconds}
            if self.cfg.base_url:
                kwargs["base_url"] = self.cfg.base_url
            self._client = anthropic.Anthropic(**kwargs)
        return self._client

    def complete(self, model: ModelConfig, request: ChatRequest) -> ChatResponse:
        system, messages = _to_anthropic_messages(request.messages)
        tools = [{"name": t.name, "description": t.description, "input_schema": dict(t.parameters)}
                 for t in request.tools]
        try:
            client = self._client_for()
            resp = client.messages.create(
                model=model.model,
                max_tokens=request.max_tokens or model.max_output_tokens,
                temperature=request.temperature,
                system=system or None,
                messages=messages,
                tools=tools or None,
            )
        except ProviderError:
            raise
        except Exception as exc:
            raise ProviderError(f"anthropic call failed: {exc}", retryable=_retryable(exc)) from exc
        return _from_anthropic(resp, model.model)


class OpenAICompatibleProvider:
    """Any OpenAI-compatible chat-completions endpoint via the official `openai` SDK
    with a custom base_url: Qwen/DashScope, DeepSeek, GLM, OpenAI, vLLM, Ollama."""

    def __init__(self, cfg: ProviderConfig):
        self.cfg = cfg
        self._client = None

    def _client_for(self):
        if self._client is None:
            openai = _require("openai", "openai")
            # Local servers (Ollama/vLLM) accept any key; the SDK still requires a non-empty string.
            self._client = openai.OpenAI(
                api_key=api_key(self.cfg) or "not-needed",
                base_url=self.cfg.base_url,
                timeout=self.cfg.timeout_seconds,
            )
        return self._client

    def complete(self, model: ModelConfig, request: ChatRequest) -> ChatResponse:
        tools = [{"type": "function", "function": {"name": t.name, "description": t.description,
                                                   "parameters": dict(t.parameters)}} for t in request.tools]
        try:
            client = self._client_for()
            resp = client.chat.completions.create(
                model=model.model,
                messages=_to_openai_messages(request.messages),
                temperature=request.temperature,
                max_tokens=request.max_tokens or model.max_output_tokens,
                tools=tools or None,
            )
        except ProviderError:
            raise
        except Exception as exc:
            raise ProviderError(f"openai-compatible call failed: {exc}", retryable=_retryable(exc)) from exc
        return _from_openai(resp, model.model)


# -- translation between the neutral shape and each provider -----------------------------

def _to_anthropic_messages(messages: tuple[Message, ...]) -> tuple[str, list[dict[str, Any]]]:
    system_parts: list[str] = []
    out: list[dict[str, Any]] = []
    for m in messages:
        if m.role == "system":
            system_parts.append(m.content)
        elif m.role == "tool":
            out.append({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": m.tool_call_id, "content": m.content}]})
        elif m.role == "assistant" and m.tool_calls:
            blocks: list[dict[str, Any]] = []
            if m.content:
                blocks.append({"type": "text", "text": m.content})
            blocks += [{"type": "tool_use", "id": tc.id, "name": tc.name, "input": dict(tc.arguments)}
                       for tc in m.tool_calls]
            out.append({"role": "assistant", "content": blocks})
        else:
            out.append({"role": m.role, "content": m.content})
    return "\n\n".join(p for p in system_parts if p), out


def _from_anthropic(resp: Any, model: str) -> ChatResponse:
    text_parts, calls = [], []
    for block in resp.content:
        if block.type == "text":
            text_parts.append(block.text)
        elif block.type == "tool_use":
            calls.append(ToolCall(id=block.id, name=block.name, arguments=dict(block.input)))
    stop = {"end_turn": "end", "stop_sequence": "end", "tool_use": "tool_use", "max_tokens": "max_tokens"}.get(
        resp.stop_reason, "end")
    usage = Usage(getattr(resp.usage, "input_tokens", 0), getattr(resp.usage, "output_tokens", 0))
    return ChatResponse(Message("assistant", "".join(text_parts), tuple(calls)), stop, model, usage)


def _to_openai_messages(messages: tuple[Message, ...]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in messages:
        if m.role == "tool":
            out.append({"role": "tool", "tool_call_id": m.tool_call_id, "content": m.content})
        elif m.role == "assistant" and m.tool_calls:
            out.append({"role": "assistant", "content": m.content or None,
                        "tool_calls": [{"id": tc.id, "type": "function",
                                        "function": {"name": tc.name, "arguments": json.dumps(dict(tc.arguments))}}
                                       for tc in m.tool_calls]})
        else:
            out.append({"role": m.role, "content": m.content})
    return out


def _from_openai(resp: Any, model: str) -> ChatResponse:
    choice = resp.choices[0]
    msg = choice.message
    calls = []
    for tc in (msg.tool_calls or []):
        try:
            args = json.loads(tc.function.arguments or "{}")
        except json.JSONDecodeError:
            args = {"_raw": tc.function.arguments}
        calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=args))
    stop = "tool_use" if calls else {"length": "max_tokens"}.get(choice.finish_reason, "end")
    u = getattr(resp, "usage", None)
    usage = Usage(getattr(u, "prompt_tokens", 0), getattr(u, "completion_tokens", 0)) if u else Usage()
    return ChatResponse(Message("assistant", msg.content or "", tuple(calls)), stop, model, usage)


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
