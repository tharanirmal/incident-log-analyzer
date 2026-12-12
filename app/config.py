"""Settings, read from environment variables.

Locally they come from a `.env` file (never committed). On the hosting site
they are typed into its settings screen. Nothing secret is written in code.
"""
from __future__ import annotations

import os

from dotenv import load_dotenv

load_dotenv()  # reads .env if it exists; real environment variables win

# The API keys themselves are not read here. Each AI package reads its own key
# from the environment (ANTHROPIC_API_KEY or GEMINI_API_KEY), so a key never
# passes through our code and cannot be logged by accident.

# Which AI service answers: "anthropic" (Claude) or "gemini" (Google).
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "anthropic")

# Claude model. Claude Opus 5.5 is the default; set
# CLAUDE_MODEL=claude-haiku-5-5 for a smaller, cheaper, faster model.
CLAUDE_MODEL = os.getenv("CLAUDE_MODEL", "claude-opus-5-5")

# How hard Claude thinks: low | medium | high | xhigh | max.
CLAUDE_EFFORT = os.getenv("CLAUDE_EFFORT", "medium")

# Gemini model, used when LLM_PROVIDER=gemini.
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")

# Seconds to wait for the AI before giving up and showing the fallback view.
AI_TIMEOUT_SECONDS = float(os.getenv("AI_TIMEOUT_SECONDS", "90"))
