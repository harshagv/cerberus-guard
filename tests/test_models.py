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


def test_real_providers_are_phase1_stubs():
    cfg = load_models_config(ROOT / "models.yaml")
    for name in ("anthropic", "dashscope"):
        provider = build_provider(cfg.providers[name])
        with pytest.raises(NotImplementedError):
            provider.complete(cfg.models["qwen3-coder"], ChatRequest((Message("user", "x"),)))


def test_api_key_comes_only_from_env(monkeypatch):
    from cerberus_warden.models.adapter import api_key
    cfg = load_models_config(ROOT / "models.yaml").providers["deepseek"]
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    with pytest.raises(ProviderError, match="not set"):
        api_key(cfg)
    monkeypatch.setenv("DEEPSEEK_API_KEY", "k")
    assert api_key(cfg) == "k"
