"""Round-trip public NKeys through the verification-only key pair."""

from unittest.mock import patch

import nkeys
import pytest

from nats_jwt.nkeys_ext import Encode, create_account_pair, keypair_from_pubkey


def test_public_key_round_trip():
    signer = create_account_pair()
    pair = keypair_from_pubkey(signer.public_key)
    assert pair.public_key == signer.public_key
    assert pair.verify(b"message", signer.sign(b"message"))


def test_prefers_native_public_key_loader():
    signer = create_account_pair()
    with patch.object(nkeys, "from_public_key", create=True) as load:
        assert keypair_from_pubkey(signer.public_key) is load.return_value
        load.assert_called_once_with(signer.public_key)


def test_public_key_length():
    short_key = Encode(nkeys.PREFIX_BYTE_ACCOUNT, bytes(31))
    with pytest.raises(ValueError, match="public NKey"):
        keypair_from_pubkey(short_key)
