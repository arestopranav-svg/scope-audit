#!/usr/bin/env python3
"""Plugin registry for v3 authorized web-audit checks (no checks yet)."""

PLUGINS = {}


def register(name):
    """Decorator to register a web-audit check plugin by unique name."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Plugin name must be a non-empty string.")
    plugin_name = name.strip()

    def _decorator(fn):
        if not callable(fn):
            raise TypeError(f"Plugin '{plugin_name}' must be callable.")
        if plugin_name in PLUGINS:
            raise ValueError(f"Plugin '{plugin_name}' is already registered.")
        PLUGINS[plugin_name] = fn
        return fn

    return _decorator
