"""Vercel entry point: Vercel runs files in api/ as serverless functions.

All the real code is in app/; this file only hands Vercel the FastAPI app.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.main import app  # noqa: E402,F401
