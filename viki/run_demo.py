"""Demo interactiva. Use --todos para comprobar los cuatro casos de una vez."""
import argparse
import sys

import requests

from commissioner import Commissioner


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--todos", action="store_true", help="ejecuta los cuatro casos y termina")
    args = parser.parse_args()
    phone = Commissioner()

    def honest():
        status, data = phone.commission()
        if status == 200:
            print(f"HTTP 200 · prueba de vuelta verificada y alta local de {data['device_id']}")
        else:
            print(f"HTTP {status} · falló el intercambio honesto")
        return status == 200

    def check_rejection(label, proof, expected, user_id=None):
        status, _ = phone.commission(proof=proof, user_id=user_id)
        print(f"HTTP {status} · {label}")
        return status == expected

    def changed_response():
        proof = phone.session.create_proof()
        # Ambos valores son canónicos. La prueba falla en la ecuación, tras el parseo.
        proof["response"] = "00" * 32 if int(proof["response"], 16) else "00" * 31 + "01"
        return check_rejection("respuesta alterada", proof, 401)

    def changed_id():
        other = "Otro" if phone.session.user_id != "Otro" else "Alterno"
        return check_rejection("UserID cambiado", phone.session.create_proof(), 401, other)

    def malformed():
        return check_rejection("estructura inválida", {"commitment": 7, "response": "00" * 32}, 400)

    cases = {"2": honest, "3": changed_response, "4": changed_id, "5": malformed}
    if args.todos:
        return 0 if all(case() for case in cases.values()) else 1

    while True:
        print("\n1. Descubrir dispositivo   2. Comisionar   3. Alterar respuesta")
        print("4. Cambiar UserID   5. Mensaje inválido   6. Ejecutar todos   0. Salir")
        choice = input("Opción: ").strip()
        if choice == "0":
            return 0
        if choice == "1":
            device = phone.discover()
            print(device["device_id"] if device else "Dispositivo no disponible.")
        elif choice == "6":
            for case in cases.values():
                if not case():
                    print("Resultado inesperado.")
        elif choice in cases:
            if not cases[choice]():
                print("Resultado inesperado.")
        else:
            print("Opción inválida.")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (requests.RequestException, ValueError) as exc:
        sys.exit(f"Falló la demo: {exc}")
