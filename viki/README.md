# Lab 7 · Incorporación de un dispositivo con pruebas de Schnorr

El foco (*Joiner*, cliente HTTP) envía su llave pública y su prueba al celular (*Commissioner*, servidor Flask). El celular verifica la prueba, registra la primera llave aceptada para ese ID y devuelve su propia prueba. El foco verifica la respuesta antes de mostrar el éxito. El HTTP 200 acredita la decisión del celular. La comprobación final ocurre en el foco, sin un tercer mensaje.

En el comisionamiento de Thread, el Joiner inicia el intercambio DTLS con el Commissioner. Reproducimos esa dirección con HTTP/JSON y usamos pruebas Schnorr en ambos sentidos. El alta del laboratorio se guarda en memoria. La [versión básica del notebook](https://github.com/TomasChac/kzp/blob/94d851c/Zero-Knowledge-Proofs.ipynb) permite estudiar el efecto de omitir la identidad. [Thread Group, figura 11](https://www.threadgroup.org/Portals/0/documents/support/CommissioningWhitePaper_658_2.pdf#page=20)

## Ejecutar la demo

Desde esta carpeta, usa Python 3 con un entorno virtual. En el equipo Linux de la demo, pip instaló las dependencias desde paquetes binarios (wheels).

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python commissioner.py
```

En otra terminal, desde la misma carpeta, ejecute la demo como foco. Para usar el menú, ejecute el mismo comando sin `--todos`.

```sh
.venv/bin/python run_demo.py --todos
```

| Caso | Resultado esperado y motivo |
|---|---|
| Intercambio honesto | HTTP 200. El celular registra el foco y devuelve su prueba. El foco verifica esa prueba antes de anunciar el éxito. |
| Respuesta escalar alterada | HTTP 401. El valor tiene formato válido y falla la ecuación. |
| Prueba presentada con otro UserID | HTTP 401. El receptor recalcula el desafío con la identidad recibida. |
| Campo con tipo incorrecto | HTTP 400. El celular rechaza el mensaje durante la validación. |

El celular escucha en `127.0.0.1:5001`. Admite `COMMISSIONER_PORT` y `COMMISSIONER_ID`. En el foco se configuran `COMMISSIONER_URL` y `DEVICE_ID`. Los dos identificadores deben ser distintos. La opción 1 consulta `GET /info` para mostrar la identidad del celular. Las opciones 2 a 5 ejercitan los cuatro casos y la 6 los repite con la misma llave del foco.

`POST /commission` recibe `user_id`, `public_key` y `proof` del foco. Una respuesta 200 incluye `commissioner_id`, `commissioner_public_key` y `commissioner_proof`. Cada prueba contiene `commitment` y `response`.

**Repetir la demo.** Cada arranque del foco genera una llave nueva. Si se reutiliza el mismo ID con otro proceso de foco y el celular todavía recuerda la llave anterior, responde **409**. Para repetir con la misma identidad criptográfica, use la opción 6 sin salir del menú. Para empezar de cero, reinicie ambos procesos.

## Qué verifica la API

Cada proceso elige un escalar privado uniforme y distinto de cero en P-256. Su punto público es **Y = xG**. En cada prueba se elige un nuevo **v** privado, se calcula **V = vG** y se envía **r = (v − cx) mod n** junto con V. El receptor calcula **rG + cY** con PyCryptodome y compara el punto completo con V. La igualdad se cumple porque los términos −cxG y cY se cancelan. Cada mensaje contiene únicamente datos públicos. Para calcular la respuesta, el emisor lee ambos escalares secretos como enteros de Python. [RFC 8235, sección 3](https://www.rfc-editor.org/rfc/rfc8235.html#section-3)

Ambos extremos calculan **c** con SHA-256 de **G, V, Y, UserID, OtherInfo**, en ese orden. Cada campo lleva delante su longitud en cuatro bytes big-endian. Los puntos tienen codificación SEC 1 sin comprimir de 65 bytes. El UserID admite de 1 a 64 caracteres ASCII alfanuméricos, guiones o guiones bajos. OtherInfo es la cadena ASCII `TEL252/Lab7/v1`. En JSON se usa hexadecimal en minúsculas y la respuesta ocupa exactamente 32 bytes. Se valida la pertenencia de los puntos a P-256, se excluye el infinito y se exige **0 ≤ r < n**. P-256 tiene cofactor 1. [RFC 8235, secciones 2.3 y 3.3](https://www.rfc-editor.org/rfc/rfc8235.html#section-3.3)

## Elección de biblioteca y alcance de FIPS

**PyCA y PyCryptodome cubren operaciones distintas de Schnorr.** PyCA permite generar llaves P-256 y validar los puntos recibidos. PyCryptodome expone la aritmética pública necesaria para comparar ambos lados de la ecuación de la RFC. La implementación está en [zkp.py](zkp.py). [API de curvas de PyCA](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ec/) · [Puntos ECC de PyCryptodome](https://www.pycryptodome.org/src/public_key/ecc)

| Operación | Implementación y alcance |
|---|---|
| Generar las llaves | `ec.generate_private_key` de PyCA genera la identidad al arrancar y una llave efímera por prueba. Sus puntos públicos son Y y V. |
| Calcular el desafío | PyCA calcula SHA-256 sobre los cinco campos con sus prefijos de longitud. |
| Calcular la respuesta | El emisor extrae x y v mediante `private_numbers().private_value`. La resta y el producto modular se ejecutan con enteros de Python, sin garantía de tiempo constante ni de borrado de esas copias en memoria. |
| Verificar | PyCA decodifica y valida Y y V. PyCryptodome opera exclusivamente con puntos y escalares públicos. La corrección de su suma, multiplicación y comparación determina la decisión de aceptación. |

**Qué validó NIST.** El programa CMVP registra el certificado **#4985**, FIPS 140-3 nivel 1, para el módulo **OpenSSL FIPS Provider 3.1.2**. Su política identifica la frontera del módulo, los entornos operativos y las condiciones del modo aprobado. Para atribuir esa validación a un uso concreto habría que identificar el módulo efectivamente instalado, comprobar las condiciones aplicables y verificar que la operación sea un servicio aprobado. La prueba Schnorr de RFC 8235 carece de tal servicio en ese certificado. [Ficha NIST CMVP #4985](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4985) · [Política de seguridad del módulo](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp4985.pdf)

**Evidencia del entorno de la demo.** Ejecutar el diagnóstico con el intérprete que utilizan los actores permite identificar las dos bibliotecas y el backend de PyCA.

```text
$ .venv/bin/python zkp.py
PyCA/cryptography: 50.0.2
OpenSSL usado por PyCA: OpenSSL 4.0.3 29 Sep 2026
Modo FIPS informado por PyCA: False
PyCryptodome (verificación pública): 4.7.0
```

El indicador de modo FIPS corresponde al backend de PyCA y se muestra como «desconocido» si la versión instalada no lo expone. Esta ejecución utilizó OpenSSL con modo FIPS inactivo. El diagnóstico por sí solo no acredita validación CMVP de la aplicación.

## Alcance de confianza

- Una prueba válida acredita conocimiento del escalar asociado al punto público y vincula el UserID a la prueba. Los identificadores y las llaves llegan por HTTP. En el primer contacto el celular confía en la primera llave válida que presenta el dispositivo. Durante la vida del proceso conserva la primera llave aceptada para cada ID y rechaza una sustitución posterior. El reinicio elimina ese registro y cada proceso genera una identidad nueva.
- Para identificar el equipo físico haría falta una referencia auténtica obtenida fuera de la conexión, por ejemplo la huella del dispositivo impresa por el fabricante. Ahí intervienen la fábrica y la integridad de la etiqueta. La demo representa el alta en la memoria del celular. Thread real utiliza credenciales de incorporación y protocolos adicionales. [Guía de OpenThread](https://openthread.io/guides/build/commissioning) · [RFC 8236](https://www.rfc-editor.org/rfc/rfc8236.html)
- OtherInfo identifica la aplicación y su versión. Es constante entre intercambios. Una prueba válida conserva su validez al repetirla bajo el mismo UserID. La protección demostrada corresponde al cambio de identidad y a la alteración de la prueba. [RFC 8235, sección 6](https://www.rfc-editor.org/rfc/rfc8235.html#section-6)
- La protección del secreto depende de la generación de llaves de PyCA/OpenSSL y del proceso que calcula la respuesta. En particular, la memoria del intérprete contiene x y v durante esa operación.

## Verificación

```sh
.venv/bin/python -m unittest -v
```

La suite incluye una transcripción pública válida calculada por separado con otra implementación de P-256. Sirve para detectar un error compartido por emisor y receptor, como intercambiar V e Y dentro del hash. También comprueba puntos y escalares inválidos, identidades, compromisos frescos y el rechazo de una prueba de vuelta inválida por el foco y la protección del registro del celular frente a un cambio de llave.
