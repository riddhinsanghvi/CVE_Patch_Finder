"""Minimal Claude Messages API client."""
import os

from .http import get_json

URL = "https://api.anthropic.com/v1/messages"
DEFAULT_MODEL = "claude-sonnet-5-6"


class ClaudeClient:
    def __init__(self, api_key, model=None):
        self.api_key = api_key
        self.model = model or os.environ.get("ADVISORY_MODEL", DEFAULT_MODEL)

    @classmethod
    def from_env(cls):
        key = os.environ.get("ANTHROPIC_API_KEY", "")
        return cls(key) if key else None

    def send(self, system, messages, tools):
        return get_json(URL, {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"},
                        {"model": self.model, "max_tokens": 4096, "system": system,
                         "messages": messages, "tools": tools}, timeout=180)
