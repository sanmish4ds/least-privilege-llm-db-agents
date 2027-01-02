"""Fail if a hosted frontier API host or SDK import reappears in runnable code."""
from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SKIP_DIR_NAMES = {
    ".git",
    ".venv",
    "__pycache__",
    "results",
    "figures",
    "overleaf",
}

# Manuscript, stored measurements, and this test file may still name historical hosts.
SKIP_FILES = {
    ROOT / "tests" / "test_no_frontier.py",
    ROOT / "tests" / "test_local_llm.py",
    ROOT / "experiments" / "local_llm.py",  # denylist of hosts the client refuses
}

HOST_MARKERS = (
    "api.openai.com",
    "openai.azure.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.x.ai",
    "api.deepseek.com",
    "api.mistral.ai",
    "openrouter.ai",
    "ai-gateway.vercel.sh",
)

SDK_MODULES = {"openai", "anthropic", "google.generativeai", "google.genai", "mistralai"}

SCAN_SUFFIXES = {".py", ".txt", ".toml", ".yml", ".yaml", ".md", ".example", ".cfg", ".ini"}


def _iter_files():
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        if path in SKIP_FILES:
            continue
        if path.suffix not in SCAN_SUFFIXES and path.name not in {".env.example"}:
            continue
        # Paper manuscript and generated TeX tables stay as historical write-up.
        if "paper" in path.parts and path.suffix in {".tex", ".bbl", ".bib"}:
            continue
        yield path


def test_no_frontier_sdk_imports():
    offenders = []
    for path in ROOT.rglob("*.py"):
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if name in SDK_MODULES or top in SDK_MODULES:
                    offenders.append(f"{path.relative_to(ROOT)}: import {name}")
    assert offenders == []


def test_no_frontier_api_hosts_in_runnable_code_or_run_docs():
    offenders = []
    for path in _iter_files():
        text = path.read_text(errors="replace")
        for marker in HOST_MARKERS:
            if marker in text:
                offenders.append(f"{path.relative_to(ROOT)}: {marker}")
    assert offenders == []


def test_hosted_provider_keys_are_not_required():
    banned = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "LLM_API_KEY")
    offenders = []
    for path in _iter_files():
        if path.suffix not in {".py", ".md", ".txt", ".example", ".toml", ".yml", ".yaml"} and path.name != ".env.example":
            continue
        text = path.read_text(errors="replace")
        for key in banned:
            if key in text:
                offenders.append(f"{path.relative_to(ROOT)}: {key}")
    assert offenders == []


def test_local_llm_env_vars_are_documented():
    example = (ROOT / ".env.example").read_text()
    readme = (ROOT / "README.md").read_text()
    for key in ("LOCAL_LLM_URL", "LOCAL_LLM_TOKEN", "LOCAL_LLM_MODEL"):
        assert key in example
        assert key in readme
    assert "replace-with-your-token" in example
