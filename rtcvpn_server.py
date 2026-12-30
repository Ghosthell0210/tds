#!/usr/bin/env python3
"""rtcvpn-server minimo compatible con la app toDus Vpn.

Signaling: XMPP toDus (im.todus.cu:1756), mensajes <m> con cuerpo CALL:/OFFER:
  CALL:<phone>                  cliente -> server
  ACCEPT:{json}                 server -> cliente (server_phone, server_jid, turn{uris,username,password})
  OFFER:<sdp>                   cliente -> server
  ANSWER:<sdp>                  server -> cliente
  READY                         cliente -> server (informativo)
WebRTC: DataChannel ordenado "todus-vpn" sobre TURN de toDus (relay-only en el cliente).
Frames binarios: [tipo 1B][sid 4B BE][len 2B BE][payload]
  0 OPEN (payload "host:port")   3 OPEN_ERROR ([status][msg])
  1 DATA                         4 OPEN_OK
  2 CLOSE                        5 PING (cliente -> server)
  6 PONG (server -> cliente)
"""
import argparse
import asyncio
import threading
import ipaddress
import os
import socket
import urllib.error
import urllib.request
import base64
import json
import re
import signal
import struct
import sys
import time
import traceback

from aiortc import RTCPeerConnection, RTCConfiguration, RTCIceServer, RTCSessionDescription

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from xproto import TodusXmpp, auth_token  # noqa: E402

MAX_CHUNK = 16384


def log(*a):
    print(time.strftime("[%H:%M:%S]"), *a, flush=True)


def cargar_env():
    ruta = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.exists(ruta):
        return
    with open(ruta, encoding="utf-8-sig") as f:
        for linea in f:
            clave, igual, valor = linea.strip().partition("=")
            if igual and not clave.startswith("#"):
                os.environ[clave.strip()] = valor.strip().strip("\"'")


cargar_env()


PERMITIDOS = set()  # fijos, de --permitir
DEL_BOT = set()     # de permitidos.txt, los gestiona el bot


def leer_lista_del_bot():
    repo, token = os.environ.get("REPO"), os.environ.get("GH_REPO_TOKEN")
    if not (repo and token):
        return
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/contents/permitidos.txt",
        headers={"Authorization": f"Bearer {token}", "User-Agent": "rtcvpn",
                 "Accept": "application/vnd.github.raw+json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            nuevos = set(r.read().decode().split())
    except urllib.error.HTTPError as e:
        if e.code != 404:
            log(f"[lista] error {e.code}")
            return
        nuevos = set()
    except OSError as e:
        log(f"[lista] error {e!r}")
        return
    if nuevos != DEL_BOT:
        DEL_BOT.clear()
        DEL_BOT.update(nuevos)
        log(f"[lista] numeros del bot: {sorted(DEL_BOT)}")


def vigilar_lista():
    while True:
        leer_lista_del_bot()
        time.sleep(30)


async def resolver_publica(host, port):
    """Devuelve una IP publica del destino; rechaza redes internas."""
    info = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = [i[4][0] for i in info]
    if not ips or not all(ipaddress.ip_address(ip).is_global for ip in ips):
        raise PermissionError(f"destino no permitido: {host}")
    return next((ip for ip in ips if ":" not in ip), ips[0])


class Xmpp(TodusXmpp):
    """Detecta cuando toDus cierra la conexion."""
    def _recv_some(self, timeout=1.0):
        self.sock.settimeout(timeout)
        try:
            data = self.sock.recv(65536)
        except TimeoutError:
            return ""
        if not data:
            self.running = False
            raise ConnectionError("XMPP cerrado por el servidor")
        return data.decode("utf-8", errors="replace")


class Sesion:
    """Conexion de un cliente: su WebRTC, su canal y sus streams."""
    def __init__(self, srv):
        self.srv = srv
        self.pc = None
        self.dc = None
        self.streams = {}  # sid -> (reader, writer)

    @property
    def x(self):
        return self.srv.x

    @property
    def turn(self):
        return self.srv.turn

    def _get_turn(self):
        return self.srv._get_turn()

    def _spawn(self, coro):
        return self.srv._spawn(coro)

    async def _handle_offer(self, offer_sdp, from_jid):
        try:
            if not self.turn:
                await self._get_turn()
            await self._close_peer()
            cfg = RTCConfiguration(iceServers=[RTCIceServer(
                urls=[u if "transport=" in u else u + "?transport=tcp" for u in self.turn["uris"]], username=self.turn["username"], credential=self.turn["password"])])
            pc = RTCPeerConnection(cfg)
            self.pc = pc

            @pc.on("connectionstatechange")
            async def _on_conn_state():
                log(f"[pc] connectionState={pc.connectionState} ice={pc.iceConnectionState} gather={pc.iceGatheringState}")

            @pc.on("iceconnectionstatechange")
            async def _on_ice_state():
                log(f"[pc] iceConnectionState={pc.iceConnectionState}")

            @pc.on("datachannel")
            def _on_dc(channel):
                self._on_datachannel(channel)

            log(f"[rtc] setRemoteDescription(offer, {len(offer_sdp)} chars)")
            await pc.setRemoteDescription(RTCSessionDescription(sdp=offer_sdp, type="offer"))
            answer = await pc.createAnswer()
            await pc.setLocalDescription(answer)
            sdp = pc.localDescription.sdp
            # solo candidatos relay al cliente (es relay-only y los host del PC no le sirven)
            out, kept, dropped = [], 0, 0
            for line in sdp.splitlines():
                if line.startswith("a=candidate:"):
                    if " typ relay " in line:
                        out.append(line)
                        kept += 1
                    else:
                        dropped += 1
                    continue
                out.append(line)
            sdp = "\r\n".join(out) + "\r\n"
            self.x.send_message(from_jid, "ANSWER:" + sdp)
            log(f"[rtc] ANSWER enviado ({len(sdp)} chars, cands relay={kept} dropped={dropped})")
        except Exception as e:
            log(f"[rtc] error en offer: {e!r}")
            traceback.print_exc()

    async def _close_peer(self):
        for sid in list(self.streams):
            self._close_stream(sid)
        if self.dc is not None:
            try:
                self.dc.close()
            except Exception:
                pass
            self.dc = None
        if self.pc is not None:
            try:
                await self.pc.close()
            except Exception:
                pass
            self.pc = None

    # ---------------- datachannel ----------------
    def _on_datachannel(self, channel):
        log(f"[dc] datachannel label={channel.label!r} id={channel.id} state={channel.readyState}")
        self.dc = channel

        @channel.on("message")
        def _on_message(message):
            self._on_dc_message(message)

        @channel.on("close")
        def _on_close():
            log("[dc] channel closed")
            if self.dc is channel:
                self.dc = None
                for sid in list(self.streams):
                    self._close_stream(sid)

    def _send_frame(self, typ: int, sid: int, payload: bytes = b""):
        dc = self.dc
        if dc is None or dc.readyState != "open":
            log(f"[dc] no abierto (state={getattr(dc, 'readyState', None)}), descarto frame tipo={typ} sid={sid}")
            return
        if len(payload) > 65535:
            payload = payload[:65535]
        frame = struct.pack(">BIH", typ, sid & 0xFFFFFFFF, len(payload)) + payload
        try:
            dc.send(frame)
        except Exception as e:
            log(f"[dc] send error: {e!r}")

    def _on_dc_message(self, message):
        if isinstance(message, str):
            return
        if not isinstance(message, (bytes, bytearray)):
            return
        b = bytes(message)
        i, n = 0, len(b)
        while i + 7 <= n:
            typ = b[i]
            sid = int.from_bytes(b[i + 1:i + 5], "big")
            ln = int.from_bytes(b[i + 5:i + 7], "big")
            if i + 7 + ln > n:
                log(f"[dc] frame truncado tipo={typ} sid={sid} len={ln} restante={n - i - 7}")
                break
            payload = b[i + 7:i + 7 + ln]
            i += 7 + ln
            self._handle_frame(typ, sid, payload)

    def _handle_frame(self, typ, sid, payload):
        if typ == 0:  # OPEN
            hp = payload.decode("utf-8", "replace")
            log(f"[open] sid={sid} -> {hp}")
            self._spawn(self._open_stream(sid, hp))
        elif typ == 1:  # DATA
            st = self.streams.get(sid)
            if st is None:
                return
            writer = st[1]
            try:
                self._spawn(self._write_stream(writer, payload))
            except Exception as e:
                log(f"[data] sid={sid} write error {e!r}")
                self._close_stream(sid)
        elif typ == 2:  # CLOSE
            log(f"[close] sid={sid} desde cliente")
            self._close_stream(sid)
        elif typ == 5:  # PING cliente -> responder PONG (tipo 6)
            self._send_frame(6, 0, b"")
        elif typ == 6:
            pass
        else:
            log(f"[dc] frame desconocido tipo={typ} sid={sid} len={len(payload)}")

    async def _write_stream(self, writer, payload):
        try:
            writer.write(payload)
            await writer.drain()
        except Exception as e:
            log(f"[data] write/drain error: {e!r}")

    def _close_stream(self, sid):
        st = self.streams.pop(sid, None)
        if st is None:
            return
        try:
            st[1].close()
        except Exception:
            pass

    async def _open_stream(self, sid, hp):
        host, port = hp, 0
        try:
            host, ps = hp.rsplit(":", 1)
            host = host.strip("[]")
            port = int(ps)
            if not (0 < port < 65536):
                raise ValueError("puerto fuera de rango")
            reader, writer = await asyncio.wait_for(asyncio.open_connection(await resolver_publica(host, port), port), timeout=20)
        except Exception as e:
            log(f"[open] sid={sid} {hp} ERROR {e!r}")
            code = 4 if isinstance(e, asyncio.TimeoutError) else 1
            self._send_frame(3, sid, bytes([code]) + str(e).encode("utf-8", "replace"))
            return
        old = self.streams.pop(sid, None)
        if old is not None:
            try:
                old[1].close()
            except Exception:
                pass
        self.streams[sid] = (reader, writer)
        log(f"[open] sid={sid} {host}:{port} CONECTADO")
        self._send_frame(4, sid, b"")
        self._spawn(self._pump(sid, reader))

    async def _pump(self, sid, reader):
        try:
            while True:
                data = await reader.read(MAX_CHUNK)
                if not data:
                    break
                self._send_frame(1, sid, data)
        except Exception as e:
            log(f"[pump] sid={sid} error {e!r}")
        finally:
            st = self.streams.pop(sid, None)
            if st is not None:
                try:
                    st[1].close()
                except Exception:
                    pass
            self._send_frame(2, sid, b"")
            log(f"[pump] sid={sid} cerrado")


class RtcVpnServer:
    def __init__(self, phone: str, res_suffix: str = "_Server"):
        self.phone = phone
        self.res_suffix = res_suffix
        self.loop = asyncio.new_event_loop()
        self.x = None
        self.turn = None
        self.sesiones = {}  # jid del cliente -> Sesion
        self._tasks = set()

    # ---------------- XMPP ----------------
    def connect_xmpp(self):
        # El password real lo da el registro SMS de xproto.py (validate_code).
        # Ya no se usa "a"*32: toDus responde 403 a secretos inventados.
        secret = (os.environ.get("XPROTO_SECRET") or "").strip()
        if not secret:
            raise RuntimeError("Falta XPROTO_SECRET en .env (password real de toDus, obtenido con el registro SMS)")
        jwt = auth_token(self.phone, secret)
        self.x = Xmpp(self.phone, jwt, res_suffix=self.res_suffix, log=log)
        self.x.on_message = self._on_xmpp_message_thread
        self.x.connect()
        log(f"[xmpp] conectado como {self.x.full_jid}")

    async def _vigilar_xmpp(self):
        # cada 30 s envia keepalive; si la sesion murio, vuelve a conectar
        while True:
            await asyncio.sleep(30)
            try:
                if not self.x.running:
                    raise ConnectionError("lector detenido")
                await self.loop.run_in_executor(None, self.x._send, "<p/>")
            except Exception as e:
                log(f"[xmpp] caido ({e!r}), reconectando")
                try:
                    self.x.close()
                    await self.loop.run_in_executor(None, self.connect_xmpp)
                except Exception as e2:
                    log(f"[xmpp] fallo al reconectar: {e2!r}")

    def _on_xmpp_message_thread(self, body, from_jid, xml):
        # corre en el hilo lector de XMPP
        self.loop.call_soon_threadsafe(self._on_xmpp_message, body, from_jid)

    def _on_xmpp_message(self, body, from_jid):
        log(f"[sig] <- {from_jid}: {body[:100]!r}")
        numero = from_jid.split("@")[0]
        if numero not in PERMITIDOS | DEL_BOT:
            log(f"[sig] rechazado: {numero} no esta en --permitir")
            return
        if body.startswith("CALL:"):
            self._spawn(self._handle_call(body[5:].strip(), from_jid))
        elif body.startswith("OFFER:"):
            sesion = self.sesiones.get(from_jid)
            if sesion is None:
                sesion = self.sesiones[from_jid] = Sesion(self)
            self._spawn(sesion._handle_offer(body[6:], from_jid))
            log(f"[sig] clientes: {len(self.sesiones)}")
        elif body.strip() == "READY":
            log(f"[sig] cliente READY ({from_jid})")
        else:
            log(f"[sig] ignorado: {body[:120]!r}")

    def _spawn(self, coro):
        t = self.loop.create_task(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)
        return t

    # ---------------- signaling ----------------
    async def _get_turn(self):
        fut = self.x.iq_send("<query xmlns='todus:turn:cred'/>", to=f"{self.phone}@im.todus.cu")
        res = await asyncio.wrap_future(fut, loop=self.loop)
        m = re.search(r"<query[^>]*>([^<]+)</query>", res)
        if not m:
            raise RuntimeError(f"TURN IQ sin query: {res[:300]}")
        creds = json.loads(base64.b64decode(m.group(1)))
        uris = []
        for u in creds.get("uris", []):
            uri = u.get("uri") if isinstance(u, dict) else None
            if uri and uri not in uris:
                uris.append(uri)
        self.turn = {"uris": uris, "username": creds["username"], "password": creds["password"]}
        log(f"[turn] creds uris={uris} user={creds['username']} ttl={creds.get('ttl')}")
        return self.turn

    async def _handle_call(self, client_phone, from_jid):
        try:
            turn = await self._get_turn()
            accept = {"server_phone": self.phone, "server_jid": self.x.full_jid, "turn": turn}
            self.x.send_message(from_jid, "ACCEPT:" + json.dumps(accept, separators=(",", ":")))
            log(f"[sig] ACCEPT -> {from_jid} (cliente {client_phone})")
        except Exception as e:
            log(f"[sig] error preparando ACCEPT: {e!r}")
            traceback.print_exc()

    # ---------------- main ----------------
    def run(self):
        self.connect_xmpp()
        asyncio.set_event_loop(self.loop)
        self._spawn(self._vigilar_xmpp())
        try:
            self.loop.run_forever()
        finally:
            try:
                for sesion in list(self.sesiones.values()):
                    self.loop.run_until_complete(sesion._close_peer())
            except Exception:
                pass
            self.x.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("phone", nargs="?", default=os.environ.get("SERVIDOR"))
    ap.add_argument("--suffix", default="_Server")
    ap.add_argument("--permitir", default=os.environ.get("PERMITIR"), help="numeros permitidos, separados por comas")
    args = ap.parse_args()
    if not args.phone or not args.permitir:
        sys.exit("Faltan SERVIDOR y PERMITIR en el archivo .env")
    PERMITIDOS.update(n.strip() for n in args.permitir.split(",") if n.strip())
    threading.Thread(target=vigilar_lista, daemon=True).start()
    srv = RtcVpnServer(args.phone, args.suffix)

    def _stop(*_):
        log("parando servidor")
        srv.loop.call_soon_threadsafe(srv.loop.stop)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _stop)
        except Exception:
            pass
    srv.run()


if __name__ == "__main__":
    main()