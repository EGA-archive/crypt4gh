"""Crypto primitives for Crypt4GH, on top of the cryptography package and PyNaCl.

This module replaces the former libsodium bindings. It keeps their function
names and returns the same bytes as libsodium. :mod:`crypt4gh.sodium` is a
deprecated alias for it.
"""

import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from nacl import bindings as nacl

from . import CIPHER_DIFF

__all__ = ['NONCE_LEN', 'KEY_LEN',
           'chacha20poly1305_encrypt', 'chacha20poly1305_decrypt',
           'derive_pk', 'kx_server', 'kx_client',
           'sign_ed25519_pk_to_curve25519', 'sign_ed25519_sk_to_curve25519']

NONCE_LEN = 12
KEY_LEN = 32

##############################################################
##
##    ChaCha20-Poly1305 (IETF), as nonce || ciphertext || MAC
##
##############################################################

def chacha20poly1305_encrypt(ciphersegment, segment, key):
    '''Encrypt `segment` into `ciphersegment`, with a random nonce.

    Returns the number of bytes written to `ciphersegment`.'''
    clen = len(segment) + CIPHER_DIFF
    if len(ciphersegment) < clen:
        raise AssertionError('Invalid buffer sizes')
    nonce = os.urandom(NONCE_LEN)
    out = memoryview(ciphersegment)
    out[:NONCE_LEN] = nonce
    ChaCha20Poly1305(key).encrypt_into(nonce, segment, None, out[NONCE_LEN:clen])
    return clen

def chacha20poly1305_decrypt(segment, ciphersegment, key):
    '''Decrypt `ciphersegment` into `segment`.

    Returns the number of bytes written to `segment`.'''
    clen = len(ciphersegment)
    if clen <= CIPHER_DIFF or len(segment) < clen - CIPHER_DIFF:
        raise AssertionError('Invalid buffer sizes')
    data = memoryview(ciphersegment)
    try:
        ChaCha20Poly1305(key).decrypt_into(data[:NONCE_LEN], data[NONCE_LEN:], None,
                                           memoryview(segment)[:clen - CIPHER_DIFF])
    except InvalidTag:
        raise ValueError('Ciphersegment decryption failed') from None
    return clen - CIPHER_DIFF

##############################################################
##
##    X25519 key exchange, as libsodium's crypto_kx
##
##############################################################

def derive_pk(sk):
    '''Return the X25519 public key of the secret key `sk`.'''
    if len(sk) != KEY_LEN:
        raise AssertionError('wrong input size')
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw()

def _session_key(sk, peer_pk, client_pk, server_pk):
    # crypto_kx hashes X25519(sk, peer_pk) || client_pk || server_pk with BLAKE2b-512.
    # The first half is the key from the server to the client, the one Crypt4GH uses.
    # BLAKE2b's digest size is one of its parameters, so a 32-byte digest would differ.
    if not len(sk) == len(client_pk) == len(server_pk) == KEY_LEN:
        raise AssertionError('Wrong key sizes')
    q = X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(peer_pk))
    h = hashlib.blake2b(digest_size=64)
    h.update(q)
    h.update(client_pk)
    h.update(server_pk)
    return h.digest()[:KEY_LEN]

def kx_server(server_pk, server_sk, client_pk):
    '''Return the session key that the server shares with the client `client_pk`.'''
    return _session_key(server_sk, client_pk, client_pk, server_pk)

def kx_client(client_pk, client_sk, server_pk):
    '''Return the session key that the client shares with the server `server_pk`.'''
    return _session_key(client_sk, server_pk, client_pk, server_pk)

##############################################################
##
##    Ed25519 keys (from OpenSSH) to X25519 keys, with libsodium
##
##############################################################

# cryptography has no API for this conversion and will not add one
# (https://github.com/pyca/cryptography/issues/5557), so PyNaCl calls libsodium.

def sign_ed25519_pk_to_curve25519(ed25519_pk):
    '''Convert an Ed25519 public key to an X25519 public key.

    Like libsodium, it rejects points that are not on the curve,
    that have a small order, or that lie outside the prime-order subgroup.'''
    if len(ed25519_pk) != 32:
        raise ValueError('Invalid ed25519 public key size')
    try:
        return nacl.crypto_sign_ed25519_pk_to_curve25519(bytes(ed25519_pk))
    except RuntimeError:
        raise RuntimeError("Can't convert ed25519 public key to curve25519.") from None

def sign_ed25519_sk_to_curve25519(ed25519_skpk):
    '''Convert an Ed25519 secret key (seed || public key) to an X25519 secret key.'''
    if len(ed25519_skpk) != 64:
        raise ValueError('Invalid ed25519 secret key size')
    try:
        return nacl.crypto_sign_ed25519_sk_to_curve25519(bytes(ed25519_skpk))
    except RuntimeError:
        raise RuntimeError("Can't convert ed25519 secret key to curve25519.") from None
