"""JetStream limit JSON keys must match nats-io/jwt/v2 (issue #22)."""

import copy
import json
from pathlib import Path

import pytest

from nats_jwt.v2.account_claims import AccountClaims, JetStreamLimits, OperatorLimits
from nats_jwt.v2.claims import serialize
from nats_jwt.v2.decoder import load_claims

FIXTURES = Path(__file__).parent / "assets" / "go_claims"

CANONICAL_KEYS = {
    "mem_storage",
    "disk_storage",
    "streams",
    "consumer",
    "max_ack_pending",
    "mem_max_stream_bytes",
    "disk_max_stream_bytes",
    "max_bytes_required",
    "tiered_limits",
}
LEGACY_KEYS = {"memory_storage", "memory_max_stream_bytes"}
TIER = "R1"


def _js_only(limits: dict) -> dict:
    """Keep JetStream keys (canonical and legacy) of a serialized limits object."""
    return {k: v for k, v in limits.items() if k in CANONICAL_KEYS | LEGACY_KEYS}


def _payload(limits: dict) -> dict:
    return {
        "sub": "SYNTHETIC_ACCOUNT_SUBJECT",
        "iss": "SYNTHETIC_OPERATOR_SUBJECT",
        "name": "synthetic-account",
        "iat": 1700000000,
        "nats": {"limits": limits, "type": "account", "version": 2},
    }


def _place(js: dict, nested: bool) -> dict:
    return {"tiered_limits": {TIER: js}} if nested else js


def _emitted(claim: AccountClaims, nested: bool) -> dict:
    limits = json.loads(serialize(claim))["nats"]["limits"]
    return limits["tiered_limits"][TIER] if nested else _js_only(limits)


def _target(claim: AccountClaims, nested: bool) -> JetStreamLimits:
    limits = claim.nats.limits
    return limits.tiered_limits[TIER] if nested else limits


@pytest.mark.parametrize(
    ("name", "wire", "flat", "tiers"),
    [
        (
            "account_jetstream.json",
            {"mem_storage": 1024, "disk_storage": -1, "mem_max_stream_bytes": 256},
            {
                "memory_storage": 1024,
                "memory_max_stream_bytes": 256,
                "disk_storage": -1,
                "streams": 0,
            },
            {},
        ),
        (
            "account_tiered.json",
            {
                "tiered_limits": {
                    "R1": {
                        "mem_storage": 2048,
                        "disk_storage": -1,
                        "mem_max_stream_bytes": 512,
                    },
                    "R3": {"mem_storage": -1, "disk_storage": 4096},
                }
            },
            {"memory_storage": 0, "disk_storage": 0},
            {
                "R1": JetStreamLimits(
                    memory_storage=2048, memory_max_stream_bytes=512, disk_storage=-1
                ),
                "R3": JetStreamLimits(memory_storage=-1, disk_storage=4096),
            },
        ),
    ],
)
def test_go_jetstream_limits_round_trip(name, wire, flat, tiers):
    payload = (FIXTURES / name).read_bytes()
    expected = json.loads(payload)["nats"]["limits"]
    assert _js_only(expected) == wire

    version, claim = load_claims(payload)

    assert isinstance(claim, AccountClaims)
    limits = claim.nats.limits
    assert {attr: getattr(limits, attr) for attr in flat} == flat
    assert limits.tiered_limits == tiers

    serialized = serialize(claim)
    assert json.loads(serialized)["nats"]["limits"] == expected
    assert load_claims(serialized) == (version, claim)


@pytest.mark.parametrize("nested", [False, True], ids=["flat", "tiered"])
@pytest.mark.parametrize(
    ("given", "emitted"),
    [
        pytest.param(
            {"mem_storage": 1024, "mem_max_stream_bytes": 256, "disk_storage": -1},
            {"mem_storage": 1024, "mem_max_stream_bytes": 256, "disk_storage": -1},
            id="canonical",
        ),
        pytest.param(
            {
                "memory_storage": 1024,
                "memory_max_stream_bytes": 256,
                "disk_storage": -1,
            },
            {"mem_storage": 1024, "mem_max_stream_bytes": 256, "disk_storage": -1},
            id="legacy",
        ),
        pytest.param(
            {
                "mem_storage": 1024,
                "memory_storage": 1024,
                "mem_max_stream_bytes": 256,
                "memory_max_stream_bytes": 256,
            },
            {"mem_storage": 1024, "mem_max_stream_bytes": 256},
            id="equal-aliases",
        ),
        pytest.param(
            {"mem_storage": -1, "mem_max_stream_bytes": -1, "streams": -1},
            {"mem_storage": -1, "mem_max_stream_bytes": -1, "streams": -1},
            id="negative",
        ),
        pytest.param(
            {
                "mem_storage": 0,
                "mem_max_stream_bytes": 0,
                "disk_storage": 0,
                "streams": 0,
            },
            {},
            id="explicit-zero-canonical",
        ),
        pytest.param(
            {"memory_storage": 0, "memory_max_stream_bytes": 0},
            {},
            id="explicit-zero-legacy",
        ),
        pytest.param({}, {}, id="omitted"),
    ],
)
def test_jetstream_limits_keys_load_and_reemit(given, emitted, nested):
    claim = AccountClaims.load(_payload(_place(given, nested)), 2)

    target = _target(claim, nested)
    assert target.memory_storage == emitted.get("mem_storage", 0)
    assert target.memory_max_stream_bytes == emitted.get("mem_max_stream_bytes", 0)
    assert target.disk_storage == emitted.get("disk_storage", 0)
    assert target.streams == emitted.get("streams", 0)

    assert _emitted(claim, nested) == emitted
    assert load_claims(serialize(claim)) == (2, claim)
    assert AccountClaims.from_json(json.dumps(_payload(_place(given, nested)))) == claim


@pytest.mark.parametrize("nested", [False, True], ids=["flat", "tiered"])
@pytest.mark.parametrize(
    ("canonical", "legacy"),
    [
        ("mem_storage", "memory_storage"),
        ("mem_max_stream_bytes", "memory_max_stream_bytes"),
    ],
)
def test_conflicting_jetstream_aliases_rejected(canonical, legacy, nested):
    limits = _place({canonical: 1, legacy: 2}, nested)

    with pytest.raises(ValueError, match=canonical):
        AccountClaims.load(_payload(limits), 2)
    with pytest.raises(ValueError, match=canonical):
        AccountClaims.from_json(json.dumps(_payload(limits)))
    with pytest.raises(ValueError, match=canonical):
        OperatorLimits.from_dict(limits)


def test_empty_tiered_limits_omitted():
    claim = AccountClaims.load(_payload({"tiered_limits": {}}), 2)

    assert claim.nats.limits.tiered_limits == {}
    assert "tiered_limits" not in json.loads(serialize(claim))["nats"]["limits"]


def test_empty_tier_kept():
    claim = AccountClaims.load(_payload(_place({}, nested=True)), 2)

    assert claim.nats.limits.tiered_limits == {TIER: JetStreamLimits()}
    assert _emitted(claim, nested=True) == {}
    assert load_claims(serialize(claim)) == (2, claim)


@pytest.mark.parametrize("nested", [False, True], ids=["flat", "tiered"])
def test_loading_aliases_does_not_mutate_input(nested):
    payload = _payload(
        _place(
            {
                "mem_storage": 1024,
                "memory_storage": 1024,
                "memory_max_stream_bytes": 256,
            },
            nested,
        )
    )
    snapshot = copy.deepcopy(payload)

    AccountClaims.load(payload, 2)

    assert payload == snapshot
