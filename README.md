# TDS — ToDus relay server

Servidor privado de intermediación para el cliente ToDus VPN.

## Estado

Base inicial importada desde los prototipos `xproto.py` y `rtcvpn_server.py`.
No se considera producción todavía: falta validar el protocolo con el cliente real,
probar TURN TCP en el proveedor y completar pruebas de integración.

## Arquitectura

- Autenticación ToDus v2 mediante protobuf y JWT.
- XMPP TLS saliente hacia `im.todus.cu:1756`.
- Obtención de credenciales TURN mediante IQ `todus:turn:cred`.
- Señalización CALL / ACCEPT / OFFER / ANSWER / READY.
- WebRTC DataChannel `todus-vpn`.
- Puentes TCP hacia destinos públicos solicitados por clientes autorizados.

El proceso no necesita publicar un puerto de entrada para la señalización descrita:
inicia la conexión XMPP saliente. El proveedor sí debe permitir conexiones TCP salientes
hacia ToDus, TURN y los destinos públicos necesarios.

## Requisitos e instalación

- Python 3.11+
- Acceso TCP saliente
- Credenciales ToDus del servidor
- Lista explícita de números autorizados

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Completa `.env` localmente. No subas credenciales, JWT ni contraseñas al repositorio.

Variables:
- `SERVIDOR`: número ToDus de la cuenta servidor.
- `XPROTO_SECRET`: secreto real obtenido por el flujo de registro ToDus.
- `PERMITIR`: números autorizados separados por coma.
- `REPO` y `GH_REPO_TOKEN`: opcionales; solo si se desea leer `permitidos.txt` desde GitHub.

## Ejecutar

```bash
python rtcvpn_server.py
```

## Seguridad inicial

- La verificación TLS está activada por defecto en XMPP.
- Se rechazan destinos que resuelvan a direcciones no públicas.
- El servidor exige una lista explícita de clientes autorizados.
- Si activas la lista remota, usa un token GitHub de mínimo privilegio y guárdalo
  únicamente en el entorno del servidor.

## Pendientes antes de producción

1. Confirmar el formato exacto de señalización y frames contra la versión actual del APK.
2. Verificar que los URIs TURN entregados por ToDus admitan transporte TCP desde el host.
3. Probar el ciclo de vida de sesiones, reconexión y cierre de streams.
4. Añadir pruebas unitarias para protobuf, parser XMPP, framing, allowlist y resolución DNS.
5. Añadir pruebas de integración con credenciales de prueba, sin incluirlas en CI.
6. Añadir límites por usuario, sesión, stream, ancho de banda y tiempo de inactividad.
7. Validar relay-only de extremo a extremo.
