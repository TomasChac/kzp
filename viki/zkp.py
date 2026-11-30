"""Pruebas Schnorr sobre P-256. Python solo intercambia datos públicos."""
import ctypes as ct
import re
import threading
import weakref
from pathlib import Path

try:
    _lib = ct.CDLL(str(Path(__file__).with_name("libschnorr.so")))
except OSError as exc:
    raise ImportError("No se pudo cargar libschnorr.so. Ejecute make en viki/.") from exc


def _function(name, result, *arguments):
    function = getattr(_lib, name)
    function.restype = result
    function.argtypes = arguments
    return function


_raw = ct.POINTER(ct.c_char)
_new = _function("identity_new", ct.c_void_p, _raw)
_free = _function("identity_free", None, ct.c_void_p)
_prove = _function("schnorr_prove", ct.c_int, ct.c_void_p, ct.c_char_p, _raw, _raw)
_verify = _function("schnorr_verify", ct.c_int, ct.c_void_p, ct.c_char_p, _raw, _raw, _raw)
_version = _function("crypto_version", ct.c_char_p)
_fips = _function("fips_properties", ct.c_int)
_provider = _function("sha256_provider", ct.c_int, _raw, ct.c_size_t)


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
        public = ct.create_string_buffer(65)
        self._identity = _new(public)
        if not self._identity:
            raise RuntimeError("OpenSSL no pudo generar la identidad.")
        weakref.finalize(self, _free, self._identity)
        self._public = public.raw.hex()
        self._lock = threading.Lock()

    def get_public_key_hex(self):
        return self._public

    def create_proof(self):
        commitment = ct.create_string_buffer(65)
        response = ct.create_string_buffer(32)
        with self._lock:
            if not _prove(self._identity, user_bytes(self.user_id), commitment, response):
                raise RuntimeError("OpenSSL no pudo generar la prueba.")
        return {"commitment": commitment.raw.hex(), "response": response.raw.hex()}

    def check_proof(self, other_user_id, other_public_key_hex, proof):
        """Devuelve el juicio criptográfico. Un formato inválido genera ValueError."""
        user = user_bytes(other_user_id)
        public = _decode(other_public_key_hex, 65)
        if not isinstance(proof, dict) or set(proof) != {"commitment", "response"}:
            raise ValueError("La prueba debe incluir commitment y response.")
        commitment = _decode(proof["commitment"], 65)
        response = _decode(proof["response"], 32)
        with self._lock:
            result = _verify(self._identity, user, public, commitment, response)
        if result == -1:
            raise ValueError("Punto P-256 inválido o respuesta fuera de rango.")
        if result == -2:
            raise RuntimeError("OpenSSL no pudo verificar la prueba.")
        return other_user_id != self.user_id and result == 1

    def verify_proof(self, other_user_id, other_public_key_hex, proof):
        try:
            return self.check_proof(other_user_id, other_public_key_hex, proof)
        except ValueError:
            return False


def evidence():
    provider = ct.create_string_buffer(128)
    if not _provider(provider, len(provider)):
        raise RuntimeError("OpenSSL no pudo seleccionar SHA-256.")
    return {
        "libcrypto": _version().decode(),
        "proveedor de SHA-256": provider.value.decode(),
        "propiedad predeterminada fips=yes": bool(_fips()),
    }


if __name__ == "__main__":
    for label, value in evidence().items():
        print(f"{label}: {value}")
