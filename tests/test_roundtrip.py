"""Round-trip v2 claim models with optional JSON fields."""

import json
import unittest

from nats_jwt.v2.account_claims import AccountClaims
from nats_jwt.v2.operator_claims import OperatorClaims
from nats_jwt.v2.user_claims import ConnectionTypeStandard, UserClaims


class ClaimRoundTripTestCase(unittest.TestCase):
    def test_omitted_name(self):
        for model, kind in (
            (OperatorClaims, "operator"),
            (AccountClaims, "account"),
            (UserClaims, "user"),
        ):
            with self.subTest(kind=kind):
                data = {"sub": "subject", "nats": {"type": kind, "version": 2}}
                claim = model.load(data, version=2)
                self.assertEqual(claim.name, "")
                self.assertNotIn("name", data)

    def test_default_user_permissions(self):
        claim = UserClaims("subject", "demo")
        data = json.loads(claim.to_json())
        self.assertNotIn("bearer_token", data["nats"])
        self.assertNotIn("allowed_connection_types", data["nats"])

        loaded = UserClaims.load(data, version=2)
        self.assertIs(loaded.nats.bearer_token, False)
        self.assertEqual(loaded.nats.allowed_connection_types, [])

    def test_explicit_user_permissions(self):
        claim = UserClaims("subject", "demo")
        claim.nats.bearer_token = True
        claim.nats.allowed_connection_types = [ConnectionTypeStandard]

        loaded = UserClaims.load(json.loads(claim.to_json()), version=2)
        self.assertEqual(loaded.name, "demo")
        self.assertIs(loaded.nats.bearer_token, True)
        self.assertEqual(loaded.nats.allowed_connection_types, [ConnectionTypeStandard])
