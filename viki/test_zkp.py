import unittest
from unittest.mock import Mock, patch

from commissioner import Commissioner
from device_server import create_app
from zkp import Session


# Transcripción pública calculada por separado usando otra implementación de P-256.
VECTOR_Y = ("041cf1d4d0f4f895d90133b8f01969668ba2c41bfba825b530aed120c4902a249"
            "76b9ed54839a5da8ed2ee6a70b5a600131ef38174036c22b76338a0100c051531")
VECTOR_PROOF = {
    "commitment": ("045fc51641757dd57416a4e92b43ac49ac67c70d7b752dbd7cb820d7178c48968b"
                   "af6da7489059142fbf847ec2a18c1d929dc2b017a4c84ddf7641351af4cd2580"),
    "response": "7169a50e006963ecfbae721c732cdd13c840bcb65b2081fcc0ed9f4f6294fe37",
}


class CommissionTests(unittest.TestCase):
    def setUp(self):
        self.device = create_app().test_client()
        self.phone = Commissioner()
        self.message = dict(user_id="Vector_P256", public_key=VECTOR_Y, proof=VECTOR_PROOF)

    def test_independent_transcript_and_return_proof(self):
        reply = self.device.post("/commission", json=self.message)
        self.assertEqual(reply.status_code, 200)
        data = reply.get_json()
        self.assertTrue(self.phone.session.verify_proof(
            data["device_id"], data["device_public_key"], data["device_proof"]))

    def test_invalid_inputs(self):
        order = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
        for edits in [
            {"user_id": 7}, {"public_key": None}, {"public_key": "04" + "00" * 64},
            {"proof": dict(VECTOR_PROOF, commitment="00" * 65)},
            {"proof": dict(VECTOR_PROOF, response=order)},
            {"proof": dict(VECTOR_PROOF, response="00 " * 16)},
        ]:
            with self.subTest(edits=edits):
                reply = self.device.post("/commission", json={**self.message, **edits})
                self.assertEqual(reply.status_code, 400)
        reply = self.device.post("/commission", data=b"{", content_type="application/json")
        self.assertEqual(reply.status_code, 400)

    def test_valid_format_wrong_equation_or_identity(self):
        for edits in [{"user_id": "Otro"}, {"proof": dict(VECTOR_PROOF, response="00" * 32)}]:
            with self.subTest(edits=edits):
                reply = self.device.post("/commission", json={**self.message, **edits})
                self.assertEqual(reply.status_code, 401)

    def test_distinct_actor_ids(self):
        self.assertFalse(Session("Vector_P256").verify_proof("Vector_P256", VECTOR_Y, VECTOR_PROOF))

    def test_fresh_commitments(self):
        proof = self.phone.session.create_proof()
        self.assertNotEqual(proof["commitment"], self.phone.session.create_proof()["commitment"])

    @patch("commissioner.requests.post")
    def test_phone_registers_only_verified_peers(self, post):
        data = dict(status="commissioned", device_id="Vector_P256",
                    device_public_key=VECTOR_Y, device_proof=VECTOR_PROOF)
        post.return_value = Mock(status_code=200)
        post.return_value.json.return_value = dict(data, device_proof={})
        with self.assertRaises(ValueError):
            self.phone.commission()
        self.assertEqual(self.phone.devices, {})
        post.return_value.json.return_value = data
        self.phone.commission()
        replacement = Session("Vector_P256")
        post.return_value.json.return_value = dict(data, device_public_key=replacement.get_public_key_hex(),
                                                   device_proof=replacement.create_proof())
        with self.assertRaises(ValueError):
            self.phone.commission()
        self.assertEqual(self.phone.devices, {"Vector_P256": VECTOR_Y})
