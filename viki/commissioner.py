import os
from threading import Lock

from flask import Flask, jsonify, request

from zkp import Session


def create_app():
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4096
    phone = Session(os.getenv("COMMISSIONER_ID", "Celular_Admin"))
    devices = {}
    registry_lock = Lock()

    @app.get("/info")
    def info():
        return jsonify(status="ready_for_commissioning", commissioner_id=phone.user_id,
                       public_key=phone.get_public_key_hex(), protocol="Schnorr RFC 8235")

    @app.post("/commission")
    def commission():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"user_id", "public_key", "proof"}:
            return jsonify(error="Se esperan user_id, public_key y proof."), 400
        try:
            valid = phone.check_proof(data["user_id"], data["public_key"], data["proof"])
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        if not valid:
            return jsonify(status="rejected", error="Prueba o identidad inválida."), 401
        reply = jsonify(status="commissioned", message="El celular verificó la prueba del foco.",
                       commissioner_id=phone.user_id,
                       commissioner_public_key=phone.get_public_key_hex(),
                       commissioner_proof=phone.create_proof())
        with registry_lock:
            if devices.setdefault(data["user_id"], data["public_key"]) != data["public_key"]:
                return jsonify(status="rejected", error="Cambió la llave registrada para este dispositivo."), 409
        return reply

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=int(os.getenv("COMMISSIONER_PORT", "5001")))
