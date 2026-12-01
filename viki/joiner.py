import os

import requests

from zkp import Session

COMMISSIONER_URL = os.getenv("COMMISSIONER_URL", "http://127.0.0.1:5001")
DEVICE_ID = os.getenv("DEVICE_ID", "Thread_SmartBulb_01")


class Joiner:
    def __init__(self, user_id=DEVICE_ID, commissioner_url=COMMISSIONER_URL):
        self.commissioner_url = commissioner_url
        self.session = Session(user_id)

    def discover(self):
        try:
            response = requests.get(f"{self.commissioner_url}/info", timeout=5)
            return response.json() if response.ok else None
        except requests.ConnectionError:
            return None

    def commission(self, proof=None, user_id=None):
        payload = {
            "user_id": self.session.user_id if user_id is None else user_id,
            "public_key": self.session.get_public_key_hex(),
            "proof": self.session.create_proof() if proof is None else proof,
        }
        response = requests.post(f"{self.commissioner_url}/commission", json=payload, timeout=5)
        data = response.json()
        if response.status_code == 200:
            if not isinstance(data, dict) or data.get("status") != "commissioned":
                raise ValueError("Respuesta inesperada del celular.")
            peer, key = data.get("commissioner_id"), data.get("commissioner_public_key")
            if not self.session.verify_proof(peer, key, data.get("commissioner_proof")):
                raise ValueError("El foco rechazó la prueba de vuelta.")
        return response.status_code, data
