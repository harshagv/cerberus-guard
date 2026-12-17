"""Model-driven agent loop: the seam for intelligent hunting on any LLM.

A team can run as a bounded tool-use loop over the provider-neutral ModelGateway. Tool
results that come from a target are wrapped as untrusted data before they re-enter the
prompt, so target-controlled text can never act as instructions. Executing a tool is still
the control plane's job — the tool implementations here call through HttpTool/ControlPlane.

The playbook strategy (playbook.py) is the default, deterministic workhorse; this runner is
how Phase 5 drives the same team-node seam with a model. It is exercised here with the mock
provider so the architecture is proven model-agnostic without a network call.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from ..models import ChatRequest, Message, ModelGateway, ToolSpec


@dataclass(frozen=True)
class ToolImpl:
    spec: ToolSpec
    run: Callable[[dict], str]  # returns the tool result as text (untrusted-wrapped if from a target)


@dataclass
class AgentResult:
    messages: list[Message]
    steps: int
    stop_reason: str
    tool_calls: list[str] = field(default_factory=list)

    @property
    def final_text(self) -> str:
        for m in reversed(self.messages):
            if m.role == "assistant" and m.content:
                return m.content
        return ""


class AgentRunner:
    def __init__(self, gateway: ModelGateway, role: str, system: str, tools: list[ToolImpl],
                 max_steps: int = 8):
        self.gateway = gateway
        self.role = role
        self.system = system
        self.tools = {t.spec.name: t for t in tools}
        self.specs = tuple(t.spec for t in tools)
        self.max_steps = max_steps

    def run(self, task: str) -> AgentResult:
        messages: list[Message] = [Message("system", self.system), Message("user", task)]
        called: list[str] = []
        for step in range(1, self.max_steps + 1):
            resp = self.gateway.complete(self.role, ChatRequest(tuple(messages), tools=self.specs))
            messages.append(resp.message)
            if resp.stop_reason != "tool_use" or not resp.message.tool_calls:
                return AgentResult(messages, step, resp.stop_reason, called)
            for call in resp.message.tool_calls:
                called.append(call.name)
                impl = self.tools.get(call.name)
                if impl is None:
                    result = f"error: unknown tool {call.name!r}"
                else:
                    try:
                        result = impl.run(dict(call.arguments))
                    except Exception as exc:  # tool failures are reported to the model, not fatal
                        result = f"error: {type(exc).__name__}: {exc}"
                messages.append(Message("tool", result, tool_call_id=call.id))
        return AgentResult(messages, self.max_steps, "max_steps", called)
