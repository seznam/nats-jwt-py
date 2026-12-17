"""Check Python model serialization against JSON from nats-io/jwt/v2."""

import json
from pathlib import Path

import pytest

from nats_jwt.v2.account_claims import AccountClaims
from nats_jwt.v2.claims import serialize
from nats_jwt.v2.decoder import load_claims
from nats_jwt.v2.operator_claims import OperatorClaims
from nats_jwt.v2.user_claims import ConnectionTypeStandard, UserClaims

FIXTURES = Path(__file__).parent / "assets" / "go_claims"


@pytest.mark.parametrize(
    ("kind", "model"),
    [("operator", OperatorClaims), ("account", AccountClaims), ("user", UserClaims)],
)
def test_go_claim_round_trip(kind, model):
    payload = (FIXTURES / f"{kind}.json").read_bytes()
    expected = json.loads(payload)
    version, claim = load_claims(payload)

    assert isinstance(claim, (OperatorClaims, AccountClaims, UserClaims))
    assert type(claim) is model
    assert version == claim.nats.version == 2
    assert claim.nats.type == kind
    assert claim.sub == expected["sub"]
    assert claim.iss == expected["iss"]
    assert claim.name == expected["name"]
    assert claim.iat == expected["iat"]

    if isinstance(claim, OperatorClaims):
        assert claim.nats.strict_signing_key_usage is True
    elif isinstance(claim, AccountClaims):
        assert claim.nats.limits.conn == 42
        assert claim.nats.default_permissions.pub.allow == ["orders.*"]
        # Go emits an empty authorization object that Python does not model.
        assert expected["nats"].pop("authorization") == {}
    else:
        assert claim.is_bearer_token() is True
        assert claim.nats.allowed_connection_types == [ConnectionTypeStandard]
        assert claim.nats.pub.allow == ["orders.*"]
        assert claim.nats.sub.deny == ["private.>"]

    serialized = serialize(claim)
    assert json.loads(serialized) == expected
    assert load_claims(serialized) == (version, claim)


def test_go_user_with_omitted_permissions():
    payload = (FIXTURES / "user_defaults.json").read_bytes()
    expected = json.loads(payload)
    assert "bearer_token" not in expected["nats"]
    assert "allowed_connection_types" not in expected["nats"]

    version, claim = load_claims(payload)
    assert isinstance(claim, UserClaims)
    assert version == claim.nats.version == 2
    assert claim.nats.type == "user"
    assert claim.sub == expected["sub"]
    assert claim.iss == expected["iss"]
    assert claim.name == expected["name"]
    assert claim.iat == expected["iat"]
    assert not claim.is_bearer_token()
    assert not claim.nats.allowed_connection_types
    assert claim.nats.pub.empty()
    assert claim.nats.sub.empty()
