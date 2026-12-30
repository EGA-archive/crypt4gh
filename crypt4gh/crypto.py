"""Crypto primitives for Crypt4GH, on top of the cryptography package.

This module replaces the former libsodium bindings. It keeps their function
names and returns the same bytes as libsodium. The two Ed25519 conversions
live in :mod:`crypt4gh.keys.ssh`, their only user. :mod:`crypt4gh.sodium` is
a deprecated alias for all of them.
"""

import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import CIPHER_DIFF

__all__ = ['NONCE_LEN', 'KEY_LEN',
           'chacha20poly1305_encrypt', 'chacha20poly1305_decrypt',
           'derive_pk', 'kx_server', 'kx_client']

NONCE_LEN = 12
KEY_LEN = 32

##############################################################
##
##    ChaCha20-Poly1305 (IETF), as nonce || ciphertext || MAC
##
##############################################################

def chacha20poly1305_encrypt(ciphersegment: memoryview, segment: memoryview, key) -> int:
    '''Encrypt `segment` into `ciphersegment`, with a random nonce.

    Returns the number of bytes written to `ciphersegment`.'''
    # assert isinstance(ciphersegment, memoryview), "ciphersegment not a memoryview"
    # assert isinstance(segment, memoryview), "segment not a memoryview"
    clen = len(segment) + CIPHER_DIFF
    if len(ciphersegment) < clen:
        raise AssertionError('ciphersegment too small')

    nonce = os.urandom(NONCE_LEN)
    ciphersegment[:NONCE_LEN] = nonce

    ChaCha20Poly1305(key).encrypt_into(nonce,
                                       segment,
                                       None,
                                       ciphersegment[NONCE_LEN:clen])
    return clen

def chacha20poly1305_decrypt(segment: memoryview, ciphersegment: memoryview, key) -> int:
    '''Decrypt `ciphersegment` into `segment`.

    Returns the number of bytes written to `segment`.'''
    # assert isinstance(ciphersegment, memoryview), "ciphersegment not a memoryview"
    # assert isinstance(segment, memoryview), "segment not a memoryview"
    clen = len(ciphersegment)
    if clen <= CIPHER_DIFF or len(segment) < clen - CIPHER_DIFF:
        raise AssertionError('Invalid buffer sizes')
    try:
        ChaCha20Poly1305(key).decrypt_into(ciphersegment[:NONCE_LEN],
                                           ciphersegment[NONCE_LEN:],
                                           None,
                                           segment[:clen - CIPHER_DIFF])
    except InvalidTag as e:
        raise ValueError('Ciphersegment decryption failed') from e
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
