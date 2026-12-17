"""Model-agnostic layer: models.yaml config and the thin provider adapter."""

from .adapter import (
    ChatProvider,
    ChatRequest,
    ChatResponse,
    Message,
    MockProvider,
    ModelGateway,
    ProviderError,
    ToolCall,
    ToolSpec,
)
from .config import ROLE_REQUIREMENTS, ModelsConfig, ToolCalling, load_models_config

__all__ = [
    "ROLE_REQUIREMENTS", "ChatProvider", "ChatRequest", "ChatResponse", "Message", "MockProvider",
    "ModelGateway", "ModelsConfig", "ProviderError", "ToolCall", "ToolCalling", "ToolSpec",
    "load_models_config",
]
