import copy
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from cerberus_warden.models import (
    ChatRequest,
    Message,
    MockProvider,
    ModelGateway,
    ModelsConfig,
    ProviderError,
    ToolCall,
    ToolSpec,
    load_models_config,
)
from cerberus_warden.models.adapter import ChatResponse, build_provider

ROOT = Path(__file__).resolve().parents[1]


def repo_config() -> dict:
    return yaml.safe_load((ROOT / "models.yaml").read_text())


def test_repo_models_yaml_is_valid():
    cfg = load_models_config(ROOT / "models.yaml")
    assert cfg.roles["finder.exploit"].model == "qwen3-coder"


def test_default_wiring_is_non_claude_first():
    cfg = load_models_config(ROOT / "models.yaml")
    for role in cfg.roles:
        assert cfg.for_role(role)[0][2].kind != "anthropic"


def test_inline_api_key_rejected():
    d = repo_config()
    d["providers"]["deepseek"]["api_key"] = "sk-live-oops"
    with pytest.raises(ValidationError):
        ModelsConfig.model_validate(d)


def test_small_model_cannot_run_exploit_loop():
    d = repo_config()
    d["roles"]["finder.exploit"] = {"model": "local-small"}
    with pytest.raises(ValidationError, match="read-only role"):
        ModelsConfig.model_validate(d)


def test_fallback_must_also_meet_bar():
    d = repo_config()
    d["roles"]["fixer.code"] = {"model": "qwen3-coder", "fallback": ["deepseek-chat"]}
    with pytest.raises(ValidationError, match="needs tool_calling='reliable'"):
        ModelsConfig.model_validate(d)


@pytest.mark.parametrize("mutate", [
    lambda d: d["roles"].pop("triage"),
    lambda d: d["roles"].__setitem__("finder.yolo", {"model": "qwen3-coder"}),
    lambda d: d["roles"].__setitem__("triage", {"model": "ghost"}),
    lambda d: d["models"]["glm"].__setitem__("provider", "ghost"),
])
def test_wiring_errors(mutate):
    d = repo_config()
    mutate(d)
    with pytest.raises(ValidationError):
        ModelsConfig.model_validate(d)


@pytest.mark.parametrize("url,ok", [
    ("https://api.example.com/v1", True),
    ("http://127.0.0.1:11434/v1", True),
    ("http://localhost:8000/v1", True),
    ("http://api.example.com/v1", False),
    ("https://user:pw@api.example.com/v1", False),
])
def test_base_url_policy(url, ok):
    d = repo_config()
    d["providers"]["deepseek"]["base_url"] = url
    if ok:
        ModelsConfig.model_validate(d)
    else:
        with pytest.raises(ValidationError):
            ModelsConfig.model_validate(d)


def _mock_config(**role_overrides) -> ModelsConfig:
    d = repo_config()
    d["models"]["mock-none"] = {"provider": "mock", "model": "m", "tool_calling": "none", "context_window": 4096}
    for role in d["roles"]:
        d["roles"][role] = {"model": "mock-reliable"}
    d["roles"].update(role_overrides)
    return ModelsConfig.model_validate(d)


def test_gateway_routes_to_role_model():
    mock = MockProvider(script=[Message("assistant", "hello")])
    gw = ModelGateway(_mock_config(), providers={"mock": mock})
    resp = gw.complete("finder.recon", ChatRequest((Message("user", "hi"),)))
    assert resp.message.content == "hello" and resp.stop_reason == "end"
    assert len(mock.requests) == 1


def test_read_only_role_cannot_get_tools():
    gw = ModelGateway(_mock_config(triage={"model": "mock-none"}), providers={"mock": MockProvider()})
    tool = ToolSpec("http.request", "send a request", {"type": "object"})
    with pytest.raises(ProviderError, match="read-only"):
        gw.complete("triage", ChatRequest((Message("user", "x"),), tools=(tool,)))


def test_gateway_falls_back_on_retryable_error():
    class Flaky:
        def complete(self, model, request):
            raise ProviderError("503", retryable=True)

    d = repo_config()
    d["providers"]["flaky"] = {"kind": "mock"}
    d["models"]["flaky-model"] = {"provider": "flaky", "model": "f", "tool_calling": "reliable", "context_window": 4096}
    for role in d["roles"]:
        d["roles"][role] = {"model": "flaky-model", "fallback": ["mock-reliable"]}
    gw = ModelGateway(ModelsConfig.model_validate(d), providers={"flaky": Flaky(), "mock": MockProvider()})
    assert gw.complete("fixer.code", ChatRequest((Message("user", "x"),))).message.content.startswith("[mock]")


def test_real_providers_need_their_sdk_installed(monkeypatch):
    """Without the optional SDK, a real provider fails with a clear, non-retryable error
    (it must not fall through to a mock or silently succeed)."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    monkeypatch.setenv("DASHSCOPE_API_KEY", "x")
    cfg = load_models_config(ROOT / "models.yaml")
    for name, missing in (("anthropic", "anthropic"), ("dashscope", "openai")):
        try:
            __import__(missing)
            continue  # SDK is installed in this environment; nothing to assert
        except ImportError:
            pass
        provider = build_provider(cfg.providers[name])
        with pytest.raises(ProviderError) as ei:
            provider.complete(cfg.models["qwen3-coder"], ChatRequest((Message("user", "x"),)))
        assert "not installed" in str(ei.value) and not ei.value.retryable


def test_anthropic_translation_roundtrip():
    """The neutral shape maps onto the Anthropic SDK call and its response maps back,
    without requiring the real SDK (a fake client stands in)."""
    from cerberus_warden.models.adapter import AnthropicProvider
    from cerberus_warden.models.config import ProviderConfig

    captured = {}

    class FakeBlock:
        def __init__(self, **kw):
            self.__dict__.update(kw)

    class FakeResp:
        content = [FakeBlock(type="text", text="hi "), FakeBlock(type="tool_use", id="t1", name="http.request", input={"url": "x"})]
        stop_reason = "tool_use"
        usage = FakeBlock(input_tokens=5, output_tokens=7)

    class FakeMessages:
        def create(self, **kw):
            captured.update(kw)
            return FakeResp()

    p = AnthropicProvider(ProviderConfig(kind="anthropic", api_key_env="ANTHROPIC_API_KEY"))
    p._client = type("C", (), {"messages": FakeMessages()})()
    req = ChatRequest((
        Message("system", "be careful"),
        Message("user", "test the login"),
        Message("assistant", "", (ToolCall("t0", "http.request", {"url": "a"}),)),
        Message("tool", "200 OK", tool_call_id="t0"),
    ), tools=(ToolSpec("http.request", "send", {"type": "object"}),))
    resp = p.complete(ModelsConfig.model_validate(repo_config()).models["claude-sonnet"], req)
    assert captured["system"] == "be careful"
    assert captured["messages"][0]["role"] == "user"
    assert captured["messages"][1]["content"][0]["type"] == "tool_use"
    assert captured["messages"][2]["content"][0]["type"] == "tool_result"
    assert captured["tools"][0]["name"] == "http.request"
    assert resp.stop_reason == "tool_use"
    assert resp.message.content == "hi " and resp.message.tool_calls[0].name == "http.request"
    assert resp.usage.output_tokens == 7


def test_openai_translation_roundtrip():
    from cerberus_warden.models.adapter import OpenAICompatibleProvider
    from cerberus_warden.models.config import ProviderConfig

    captured = {}

    class FakeFn:
        def __init__(self, name, arguments):
            self.name, self.arguments = name, arguments

    class FakeTC:
        def __init__(self):
            self.id, self.type, self.function = "c1", "function", FakeFn("http.request", '{"url": "x"}')

    class FakeMsg:
        content = None
        tool_calls = [FakeTC()]

    class FakeChoice:
        message = FakeMsg()
        finish_reason = "tool_calls"

    class FakeResp:
        choices = [FakeChoice()]
        usage = type("U", (), {"prompt_tokens": 3, "completion_tokens": 4})()

    class FakeCompletions:
        def create(self, **kw):
            captured.update(kw)
            return FakeResp()

    p = OpenAICompatibleProvider(ProviderConfig(kind="openai_compatible", base_url="https://api.deepseek.com/v1", api_key_env="DEEPSEEK_API_KEY"))
    p._client = type("C", (), {"chat": type("Ch", (), {"completions": FakeCompletions()})()})()
    req = ChatRequest((
        Message("user", "go"),
        Message("assistant", "", (ToolCall("c0", "http.request", {"url": "a"}),)),
        Message("tool", "body", tool_call_id="c0"),
    ), tools=(ToolSpec("http.request", "send", {"type": "object"}),))
    import os
    os.environ["DEEPSEEK_API_KEY"] = "k"
    resp = p.complete(ModelsConfig.model_validate(repo_config()).models["deepseek-chat"], req)
    assert captured["messages"][1]["tool_calls"][0]["function"]["name"] == "http.request"
    assert captured["messages"][2]["role"] == "tool"
    assert captured["tools"][0]["type"] == "function"
    assert resp.stop_reason == "tool_use" and resp.message.tool_calls[0].arguments == {"url": "x"}
    assert resp.usage.input_tokens == 3


def test_api_key_comes_only_from_env(monkeypatch):
    from cerberus_warden.models.adapter import api_key
    cfg = load_models_config(ROOT / "models.yaml").providers["deepseek"]
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with pytest.raises(ProviderError, match="not set"):
        api_key(cfg)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "k")
    assert api_key(cfg) == "k"
