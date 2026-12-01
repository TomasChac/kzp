"""Schnorr sobre P-256 con PyCA para las llaves y PyCryptodome para verificar."""
import re
from importlib.metadata import version

from Crypto.PublicKey.ECC import EccPoint
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


CURVE = ec.SECP256R1()
# Orden del generador de P-256 (NIST SP 800-186).
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
CONTEXT = b"TEL252/Lab7/v1"


def _encode_point(public_key):
    return public_key.public_bytes(serialization.Encoding.X962,
                                   serialization.PublicFormat.UncompressedPoint)


def _public_point(encoded):
    if encoded[0] != 4:
        raise ValueError("Se requiere un punto P-256 sin comprimir.")
    key = ec.EllipticCurvePublicKey.from_encoded_point(CURVE, encoded)
    coordinates = key.public_numbers()
    return EccPoint(coordinates.x, coordinates.y, curve="P-256")


# El múltiplo público 1·G identifica la misma base en ambas bibliotecas.
GENERATOR_BYTES = _encode_point(ec.derive_private_key(1, CURVE).public_key())
GENERATOR = _public_point(GENERATOR_BYTES)


def _challenge(commitment, public, user):
    digest = hashes.Hash(hashes.SHA256())
    for field in (GENERATOR_BYTES, commitment, public, user, CONTEXT):
        digest.update(len(field).to_bytes(4, "big"))
        digest.update(field)
    return int.from_bytes(digest.finalize(), "big") % ORDER


def user_bytes(user_id):
    if not isinstance(user_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", user_id):
        raise ValueError("UserID debe tener de 1 a 64 letras ASCII, dígitos, guiones o guiones bajos.")
    return user_id.encode("ascii")


def _decode(value, size):
    if (not isinstance(value, str) or len(value) != 2 * size
            or not re.fullmatch(r"[0-9a-f]+", value)):
        raise ValueError("Campo hexadecimal inválido o de longitud incorrecta.")
    return bytes.fromhex(value)


class Session:
    def __init__(self, user_id="Device"):
        user_bytes(user_id)
        self.user_id = user_id
        self._key = ec.generate_private_key(CURVE)
        self._public = _encode_point(self._key.public_key())

    def get_public_key_hex(self):
        return self._public.hex()

    def create_proof(self):
        ephemeral = ec.generate_private_key(CURVE)
        commitment = _encode_point(ephemeral.public_key())
        c = _challenge(commitment, self._public, user_bytes(self.user_id))
        # Solo esta cuenta opera con los escalares secretos como enteros de Python.
        x = self._key.private_numbers().private_value
        v = ephemeral.private_numbers().private_value
        r = (v - c * x) % ORDER
        return {"commitment": commitment.hex(), "response": r.to_bytes(32, "big").hex()}

    def check_proof(self, other_user_id, other_public_key_hex, proof):
        """Devuelve el juicio criptográfico. Un formato inválido genera ValueError."""
        user = user_bytes(other_user_id)
        public = _decode(other_public_key_hex, 65)
        if not isinstance(proof, dict) or set(proof) != {"commitment", "response"}:
            raise ValueError("La prueba debe incluir commitment y response.")
        commitment = _decode(proof["commitment"], 65)
        r = int.from_bytes(_decode(proof["response"], 32), "big")
        if r >= ORDER:
            raise ValueError("Respuesta fuera de rango.")
        y_point = _public_point(public)
        v_point = _public_point(commitment)
        c = _challenge(commitment, public, user)
        return other_user_id != self.user_id and v_point == GENERATOR * r + y_point * c

    def verify_proof(self, other_user_id, other_public_key_hex, proof):
        try:
            return self.check_proof(other_user_id, other_public_key_hex, proof)
        except ValueError:
            return False


def evidence():
    from cryptography.hazmat.backends.openssl import backend

    return {
        "PyCA/cryptography": version("cryptography"),
        "OpenSSL usado por PyCA": backend.openssl_version_text(),
        "Modo FIPS informado por PyCA": getattr(backend, "_fips_enabled", "desconocido"),
        "PyCryptodome (verificación pública)": version("pycryptodome"),
    }


if __name__ == "__main__":
    for label, value in evidence().items():
        print(f"{label}: {value}")
