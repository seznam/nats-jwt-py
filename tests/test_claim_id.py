from unittest.mock import patch

from nats_jwt.nkeys_ext import create_operator_pair
from nats_jwt.v2.operator_claims import OperatorClaims


def test_reencoding_unchanged_claims_keeps_id():
    signer = create_operator_pair()
    claims = OperatorClaims(signer.public_key.decode(), "operator")

    with patch("nats_jwt.v2.claims.time.time", return_value=1700000000):
        token = claims.encode(signer)
        first_id = claims.jti
        second_token = claims.encode(signer)

    assert first_id
    assert claims.jti == first_id
    assert second_token == token


def test_reencoding_updated_claims_matches_fresh_claims():
    signer = create_operator_pair()
    subject = signer.public_key.decode()
    claims = OperatorClaims(subject, "original")
    fresh = OperatorClaims(subject, "updated")

    with patch("nats_jwt.v2.claims.time.time", return_value=1700000000):
        claims.encode(signer)
        first_id = claims.jti
        claims.name = "updated"
        claims.encode(signer)
        fresh.encode(signer)

    assert claims.jti != first_id
    assert claims.jti == fresh.jti
