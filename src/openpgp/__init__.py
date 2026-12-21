"""Python bindings for rPGP with a Rust-shaped module layout."""

from . import armor, composed, crypto, errors, packet, ser, types, util
from ._openpgp import VERSION

__all__ = [
    "VERSION",
    "armor",
    "composed",
    "crypto",
    "errors",
    "packet",
    "ser",
    "types",
    "util",
]
