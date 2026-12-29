"""Deprecated alias for :mod:`crypt4gh.crypto`, to be removed in version 2.

It also re-exports the two Ed25519 conversions from :mod:`crypt4gh.keys.ssh`,
so it keeps all seven functions of the former libsodium bindings.
"""

import warnings

from .crypto import *  # noqa: F403
from .crypto import __all__ as _crypto_all
from .keys.ssh import sign_ed25519_pk_to_curve25519, sign_ed25519_sk_to_curve25519

__all__ = _crypto_all + ['sign_ed25519_pk_to_curve25519', 'sign_ed25519_sk_to_curve25519']

warnings.warn(
    "crypt4gh.sodium is deprecated, use crypt4gh.crypto "
    "and crypt4gh.keys.ssh for the Ed25519 conversions",
    DeprecationWarning,
    stacklevel=2,
)
