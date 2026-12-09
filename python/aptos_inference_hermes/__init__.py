"""Hermes Agent model provider for the Aptos confidential inference router.

Hermes imports this file when it discovers the plugin. The import registers the provider
`aptos`. Outside Hermes, for example in the unit tests, the import registers nothing.
"""

from __future__ import annotations

try:
    from providers import register_provider
except ImportError:
    register_provider = None

if register_provider is not None:
    from ._profile import build_profile

    register_provider(build_profile())
