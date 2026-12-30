import base64
import logging

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_ssh_private_key, load_ssh_public_key
from nacl import bindings as nacl

from ..exceptions import exit_on_invalid_passphrase

LOG = logging.getLogger(__name__)

MAGIC_WORD = b'openssh-key-v1\x00'


# cryptography cannot convert ed25519 keys to x25519 and will not add that
# (https://github.com/pyca/cryptography/issues/5557), so PyNaCl calls libsodium.

def sign_ed25519_pk_to_curve25519(ed25519_pk: bytes):
    '''Convert an Ed25519 public key to an X25519 public key.

    Like libsodium, it rejects points that are not on the curve,
    that have a small order, or that lie outside the prime-order subgroup.'''
    if len(ed25519_pk) != 32:
        raise ValueError('Invalid ed25519 public key size')
    try:
        return nacl.crypto_sign_ed25519_pk_to_curve25519(ed25519_pk)
    except RuntimeError as e:
        raise ValueError("Can't convert ed25519 public key to curve25519.") from e

def sign_ed25519_sk_to_curve25519(ed25519_skpk: bytes):
    '''Convert an Ed25519 secret key (seed || public key) to an X25519 secret key.'''
    if len(ed25519_skpk) != 64:
        raise ValueError('Invalid ed25519 secret key size')
    try:
        return nacl.crypto_sign_ed25519_sk_to_curve25519(ed25519_skpk)
    except RuntimeError as e:
        raise ValueError("Can't convert ed25519 secret key to curve25519.") from e


@exit_on_invalid_passphrase
def parse_private_key(stream, callback):
    '''Parse an OpenSSH ed25519 private key.

    The stream holds the key decoded from PEM.
    get_private_key has already read the MAGIC_WORD from it.

    The callback is only asked for the passphrase if the key is encrypted.
    Returns the X25519 secret key and public key.'''

    # cryptography only reads the PEM format, so wrap the key in it again
    data = (b'-----BEGIN OPENSSH PRIVATE KEY-----\n'
            + base64.encodebytes(MAGIC_WORD + stream.read())
            + b'-----END OPENSSH PRIVATE KEY-----\n')
    try:
        key = load_ssh_private_key(data, password=None)
    except TypeError: # the key is encrypted; data is always bytes here
        assert( callback and callable(callback) )
        passphrase = callback().encode()
        if not passphrase:
            raise ValueError("Passphrase required")
        key = load_ssh_private_key(data, password=passphrase)

    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('Unsupported SSH key type: only ed25519 is supported')

    sk = key.private_bytes_raw()
    pk = key.public_key().public_bytes_raw()
    return (sign_ed25519_sk_to_curve25519(sk + pk),
            sign_ed25519_pk_to_curve25519(pk))


def get_public_key(line):
    '''Read an OpenSSH ed25519 public key and return the X25519 public key.'''
    key = load_ssh_public_key(line)
    if not isinstance(key, Ed25519PublicKey):
        key_type = line.split(b' ', 1)[0]
        raise ValueError(f'Unsupported SSH key format: {key_type.decode()}')
    return sign_ed25519_pk_to_curve25519(key.public_bytes_raw())
