import os

import requests

from zkp import Session

DEVICE_URL = os.getenv("DEVICE_URL", "http://127.0.0.1:5001")
COMMISSIONER_ID = os.getenv("COMMISSIONER_ID", "Celular_Admin")


class Commissioner:
    def __init__(self, user_id=COMMISSIONER_ID, device_url=DEVICE_URL):
        self.device_url = device_url
        self.session = Session(user_id)
        self.devices = {}

    def discover(self):
        try:
            response = requests.get(f"{self.device_url}/info", timeout=5)
            return response.json() if response.ok else None
        except requests.ConnectionError:
            return None

    def commission(self, proof=None, user_id=None):
        payload = {
            "user_id": self.session.user_id if user_id is None else user_id,
            "public_key": self.session.get_public_key_hex(),
            "proof": self.session.create_proof() if proof is None else proof,
        }
        response = requests.post(f"{self.device_url}/commission", json=payload, timeout=5)
        data = response.json()
        if response.status_code == 200:
            if not isinstance(data, dict) or data.get("status") != "commissioned":
                raise ValueError("Respuesta inesperada del dispositivo.")
            peer, key = data.get("device_id"), data.get("device_public_key")
            if not self.session.verify_proof(peer, key, data.get("device_proof")):
                raise ValueError("El celular rechazó la prueba de vuelta.")
            if peer in self.devices and self.devices[peer] != key:
                raise ValueError("Cambió la llave registrada para este dispositivo.")
            self.devices[peer] = key
        return response.status_code, data
