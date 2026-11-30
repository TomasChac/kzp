import os

from flask import Flask, jsonify, request

from zkp import Session


def create_app():
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4096
    device = Session(os.getenv("DEVICE_ID", "Thread_SmartBulb_01"))

    @app.get("/info")
    def info():
        return jsonify(status="ready_for_commissioning", device_id=device.user_id,
                       public_key=device.get_public_key_hex(), protocol="Schnorr RFC 8235")

    @app.post("/commission")
    def commission():
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"user_id", "public_key", "proof"}:
            return jsonify(error="Se esperan user_id, public_key y proof."), 400
        try:
            valid = device.check_proof(data["user_id"], data["public_key"], data["proof"])
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        if not valid:
            return jsonify(status="rejected", error="Prueba o identidad inválida."), 401
        return jsonify(status="commissioned", message="El dispositivo verificó la prueba del celular.",
                       device_id=device.user_id,
                       device_public_key=device.get_public_key_hex(),
                       device_proof=device.create_proof())

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=int(os.getenv("DEVICE_PORT", "5001")))
