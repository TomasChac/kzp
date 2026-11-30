# Lab 7 · Incorporación de un dispositivo con pruebas de Schnorr

El dispositivo y el celular se ejecutan como procesos Python separados. El celular envía su valor público y una prueba de conocimiento. El dispositivo verifica la prueba y devuelve la suya. El celular da de alta el dispositivo en memoria después de verificar esa respuesta. La API tiene una ruta de comisionamiento y otra de consulta. La [versión básica del notebook](../Zero-Knowledge-Proofs.ipynb) permite estudiar el efecto de omitir la identidad del desafío.

## Ejecutar la demo

Desde esta carpeta en Linux se necesitan Python 3, un compilador C11, Make, pkg-config y los archivos de desarrollo de OpenSSL 3 o posterior. En Fedora el paquete de desarrollo es `openssl-devel`; en Debian y Ubuntu es `libssl-dev`. El módulo C se enlaza contra la libcrypto del sistema.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
make
python device_server.py
```

En otra terminal, desde la misma carpeta, ejecute la demo completa. Para usar el menú, ejecute el mismo comando sin `--todos`.

```sh
.venv/bin/python run_demo.py --todos
```

| Caso | Resultado esperado y motivo |
|---|---|
| Intercambio honesto | HTTP 200. El celular comprueba además la prueba de vuelta antes de registrar el alta. |
| Respuesta escalar alterada | HTTP 401. El valor tiene formato válido y falla la ecuación. |
| Prueba presentada con otro UserID | HTTP 401. El receptor recalcula el desafío con la identidad recibida. |
| Campo con tipo incorrecto | HTTP 400. El dispositivo rechaza el mensaje durante la validación. |

El servidor escucha en `127.0.0.1:5001`. Se pueden configurar `DEVICE_PORT` y `DEVICE_ID` en el dispositivo, y `DEVICE_URL` y `COMMISSIONER_ID` en el celular. Los dos identificadores deben ser distintos. `GET /info` publica la identidad y la llave pública del dispositivo. `POST /commission` recibe `user_id`, `public_key` y `proof`, que contiene `commitment` y `response`.

## Qué verifica la API

Cada proceso elige un escalar privado uniforme y distinto de cero en P-256. Su punto público es **Y = xG**. En cada prueba se elige un nuevo **v** privado, se calcula **V = vG** y se envía **r = (v − cx) mod n** junto con V. El receptor calcula **rG + cY** con OpenSSL y compara el punto completo con V. La igualdad se cumple porque los términos −cxG y cY se cancelan. El valor privado y el nonce se manejan en C y los mensajes solo contienen información pública. [RFC 8235, sección 3](https://www.rfc-editor.org/rfc/rfc8235.html#section-3)

Ambos extremos calculan **c** con SHA-256 de **G, V, Y, UserID, OtherInfo**, en ese orden. Cada campo lleva delante su longitud en cuatro bytes big-endian. Los puntos tienen codificación SEC 1 sin comprimir de 65 bytes. El UserID admite de 1 a 64 caracteres ASCII alfanuméricos, guiones o guiones bajos. OtherInfo es la cadena ASCII `TEL252/Lab7/v1`. En JSON se usa hexadecimal en minúsculas y la respuesta ocupa exactamente 32 bytes. Se valida la pertenencia de los puntos a P-256, se excluye el infinito y se exige **0 ≤ r < n**. P-256 tiene cofactor 1. [RFC 8235, secciones 2.3 y 3.3](https://www.rfc-editor.org/rfc/rfc8235.html#section-3.3)

## Elección de biblioteca y alcance de FIPS

**Elegimos OpenSSL porque permite expresar directamente la ecuación que pide la pauta.** En [schnorr.c](schnorr.c), `EC_POINT_mul` calcula la combinación de puntos y `EC_POINT_cmp` compara el resultado en la curva. El código de aplicación compone estas operaciones según RFC 8235. PyCA/cryptography ofrece una interfaz mantenida para generar llaves EC, firmar con ECDSA y realizar ECDH. Su API pública documentada carece de la combinación de puntos necesaria aquí. Usamos una sola libcrypto para las dos partes de la prueba. La versión anterior usaba python-ecdsa, cuyo proyecto desaconseja el uso productivo. [Operaciones de puntos de OpenSSL](https://docs.openssl.org/3.5/man3/EC_POINT_add/#description) · [API pública de PyCA](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ec/) · [Declaración de python-ecdsa](https://github.com/tlsfuzzer/python-ecdsa#pure-python-ecdsa-and-ecdh)

| Operación | Qué ejecuta la demo | Qué se puede respaldar |
|---|---|---|
| Generación de x y v | `BN_priv_rand_range_ex` obtiene muestras en el rango del orden. Se descarta cero. | Usa el generador privado de OpenSSL. La política de un módulo validado especifica los generadores y condiciones cubiertos. [Documentación de OpenSSL](https://docs.openssl.org/3.5/man3/BN_rand/) |
| Desafío SHA-256 | La interfaz EVP selecciona la implementación del hash. | La demo permite identificar el proveedor de SHA-256 seleccionado en ese entorno. |
| Cálculo de r y verificación | Operaciones `BN_*` y `EC_POINT_*` de libcrypto sobre P-256. | Estas interfaces de bajo nivel y la composición Schnorr quedan fuera de una afirmación de servicio aprobado basada en el certificado citado. Usar una curva estandarizada por sí solo resulta insuficiente. [Guía FIPS de OpenSSL](https://docs.openssl.org/3.5/man7/fips_module/) |

**Qué validó NIST.** El programa CMVP registra el certificado **#4985**, FIPS 140-3 nivel 1, para el módulo **OpenSSL FIPS Provider 3.1.2**. Su política identifica la frontera del módulo, los entornos operativos y las condiciones del modo aprobado. Para atribuir esa validación a un uso concreto habría que identificar el módulo efectivamente instalado, comprobar las condiciones aplicables y verificar que la operación sea un servicio aprobado. La prueba Schnorr de RFC 8235 carece de tal servicio en ese certificado. [Ficha NIST CMVP #4985](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4985) · [Política de seguridad del módulo](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp4985.pdf)

**Qué ejecutamos.** El 30 de noviembre de 2026, en el equipo Linux de la demo, obtuvimos la siguiente salida cargando el mismo módulo nativo que usan ambos actores. Este diagnóstico consulta la versión de la biblioteca, el proveedor seleccionado para SHA-256 y la propiedad FIPS predeterminada del proceso.

```text
$ .venv/bin/python zkp.py
libcrypto: OpenSSL 4.0.3 29 Sep 2026
proveedor de SHA-256: default
propiedad predeterminada fips=yes: False
```

La evidencia respalda la elección de OpenSSL y documenta el entorno probado. El hash se ejecutó con el proveedor `default`. La validación CMVP pertenece al módulo identificado en el certificado y la demo queda fuera de esa afirmación. El diagnóstico debe repetirse en el equipo de la presentación.

## Alcance de confianza

- Una prueba válida acredita conocimiento del escalar asociado al punto público y vincula el UserID a la prueba. Los identificadores y las llaves llegan por HTTP. En el primer contacto el celular confía en el dispositivo que responde. Durante la vida del proceso conserva la primera llave aceptada para cada ID y rechaza una sustitución posterior. El reinicio elimina ese registro y cada proceso genera una identidad nueva.
- Para identificar el equipo físico haría falta una referencia auténtica obtenida fuera de la conexión, por ejemplo la huella del dispositivo impresa por el fabricante. Ahí intervienen la fábrica y la integridad de la etiqueta. La demo representa el alta en la memoria del celular. Thread real utiliza credenciales de incorporación y protocolos adicionales. [Guía de OpenThread](https://openthread.io/guides/build/commissioning) · [RFC 8236](https://www.rfc-editor.org/rfc/rfc8236.html)
- OtherInfo identifica la aplicación y su versión. Es constante entre intercambios. Una prueba válida conserva su validez al repetirla bajo el mismo UserID. La protección demostrada corresponde al cambio de identidad y a la alteración de la prueba. [RFC 8235, sección 6](https://www.rfc-editor.org/rfc/rfc8235.html#section-6)
- La generación depende de la aleatoriedad de OpenSSL. El módulo libera los escalares privados con borrado explícito. La composición completa de las operaciones escalares carece de una auditoría de tiempo constante en este proyecto.

## Verificación

```sh
.venv/bin/python -m unittest -v
```

La suite incluye una transcripción pública válida calculada por separado con otra implementación de P-256. Sirve para detectar un error compartido por emisor y receptor, como intercambiar V e Y dentro del hash. También comprueba puntos y escalares inválidos, identidades, compromisos frescos y el comportamiento del celular cuando la prueba devuelta falla o cambia la llave ya registrada.
