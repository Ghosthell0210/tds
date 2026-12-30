"""Cliente XMPP minimo toDus (mismo handshake que la app toDus Vpn) para pruebas de servidor rtcvpn."""
import base64, concurrent.futures, hashlib, json, random, re, secrets, socket, ssl, string, threading, time, uuid
import requests

HOST, PORT = "im.todus.cu", 1756
ALPHA = string.ascii_letters + string.digits

# Verificado capturando un HAR real de web.todus.cu haciendo login (DevTools -> Network ->
# click derecho sobre la request a auth.todus.cu -> "Save all as HAR"). Si esto vuelve a
# fallar, repite la captura y compara content-type / user-agent / field3 de /v2/auth/token
# contra lo que haya cambiado.
AUTH_CONTENT_TYPE = "application/octet-stream"
AUTH_USER_AGENT = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Mobile Safari/537.36"
AUTH_BUILD_CODE = "21846"  # field 3 de /v2/auth/token -- visto en captura real del 2026-12-30


def pb_field(num: int, data: bytes) -> bytes:
    out = bytearray([(num << 3) | 2])
    n = len(data)
    while n > 127:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    out += data
    return bytes(out)


def _decode_varint(data: bytes, i: int):
    result = shift = 0
    while True:
        b = data[i]
        result |= (b & 0x7F) << shift
        i += 1
        if not (b & 0x80):
            return result, i
        shift += 7


def _decode_fields(data: bytes) -> dict:
    """Parser protobuf minimo: suficiente para los mensajes planos (sin nesting) que usa el auth de toDus."""
    fields: dict = {}
    i = 0
    while i < len(data):
        tag, i = _decode_varint(data, i)
        num, wire = tag >> 3, tag & 7
        if wire == 0:
            val, i = _decode_varint(data, i)
        elif wire == 2:
            ln, i = _decode_varint(data, i)
            val = data[i:i + ln]
            i += ln
        else:
            raise ValueError(f"wire type {wire} no soportado")
        fields.setdefault(num, []).append(val)
    return fields


def _normalize_phone(phone: str) -> str:
    digits = "".join(c for c in phone if c.isdigit())
    if digits.startswith("00"):
        digits = digits[2:]
    m = re.search(r"(53)?(\d{8})$", digits)
    if not m:
        return digits
    return "53" + m.group(2)


def _auth_headers() -> dict:
    return {"content-type": AUTH_CONTENT_TYPE, "user-agent": AUTH_USER_AGENT}


def request_code(phone: str) -> str:
    """Paso 1: pide a toDus que mande el SMS con el codigo de verificacion.

    Devuelve el "reserve token" (un uuid4) que hay que reusar tal cual en
    validate_code() -- toDus lo valida contra lo que mando aqui.
    """
    phone = _normalize_phone(phone)
    reserve_token = str(uuid.uuid4())
    body = pb_field(1, phone.encode()) + pb_field(2, reserve_token.encode())
    r = requests.post(
        "https://auth.todus.cu/v2/auth/users.reserve", data=body,
        headers=_auth_headers(), timeout=30,
    )
    if r.status_code != 200:
        raise RuntimeError(f"users.reserve {r.status_code}: {r.text[:200]}")
    return reserve_token


def validate_code(phone: str, reserve_token: str, code: str) -> str:
    """Paso 2: confirma el codigo recibido por SMS. Devuelve el password real (visto: ~50 chars alfanumericos)."""
    phone = _normalize_phone(phone)
    code = code.strip()
    body = (
        pb_field(1, phone.encode())
        + pb_field(2, reserve_token.encode())
        + pb_field(3, code.encode())
    )
    r = requests.post(
        "https://auth.todus.cu/v2/auth/users.register", data=body,
        headers=_auth_headers(), timeout=30,
    )
    if r.status_code != 200:
        raise RuntimeError(f"users.register {r.status_code}: {r.text[:200]}")
    fields = _decode_fields(r.content)
    if not fields.get(1):
        raise RuntimeError(f"sin password en la respuesta: {r.content[:200]!r}")
    password = fields[1][0].decode()
    if len(password) < 20:
        raise RuntimeError(f"password sospechoso (muy corto): {password!r}")
    return password


def auth_token(phone: str, secret: str) -> str:
    """secret aqui DEBE ser el password real devuelto por validate_code() -- ya no acepta 'a'*32."""
    phone = _normalize_phone(phone)
    body = (
        pb_field(1, phone.encode())
        + pb_field(2, secret.encode())
        + pb_field(3, AUTH_BUILD_CODE.encode())
    )
    r = requests.post(
        "https://auth.todus.cu/v2/auth/token", data=body,
        headers=_auth_headers(), timeout=25,
    )
    if r.status_code == 403:
        raise RuntimeError("auth 403: password invalido/vencido -- hay que re-registrar con request_code()/validate_code()")
    if r.status_code != 200:
        raise RuntimeError(f"auth {r.status_code}: {r.text[:200]}")
    fields = _decode_fields(r.content)
    token = fields.get(2, [b""])[0].decode(errors="ignore")
    if token.startswith("eyJ"):
        return token
    m = re.search(rb"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", r.content)
    if m:
        return m.group(0).decode()
    raise RuntimeError(f"no jwt in auth response: {r.content[:200]!r}")


def xml_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("'", "&apos;").replace('"', "&quot;")


def xml_unescape(s: str) -> str:
    return (s.replace("&apos;", "'").replace("&quot;", '"').replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"))


class TodusXmpp:
    def __init__(self, phone: str, jwt: str, res_suffix: str = "_Android", verify: bool = True, log=print):
        self.phone = phone
        self.jwt = jwt
        self.res = hashlib.md5(phone.encode()).hexdigest() + res_suffix
        self.full_jid = f"{phone}@im.todus.cu/{self.res}"
        self.verify = verify
        self.log = log
        self.sock = None
        self.buf = ""
        self.lock = threading.Lock()
        self.inbox = []          # (kind, xml)
        self.iq_waiters = {}     # id -> [xml]
        self.iq_futures = {}     # id -> concurrent.futures.Future (thread-safe)
        self.running = False
        self.on_message = None   # callback(body, from_jid, xml)

    # ---------- low level ----------
    def _send(self, data: str):
        with self.lock:
            self.sock.sendall(data.encode("utf-8"))

    def _recv_some(self, timeout=1.0):
        self.sock.settimeout(timeout)
        try:
            return self.sock.recv(65536).decode("utf-8", errors="replace")
        except socket.timeout:
            return ""

    def _wait_for(self, needles, timeout=15.0):
        end = time.time() + timeout
        buf = ""
        while time.time() < end:
            buf += self._recv_some(0.5)
            for n in needles:
                if n in buf:
                    return buf
        raise TimeoutError(f"no llego {needles}; recibido={buf[:300]!r}")

    def connect(self):
        raw = socket.create_connection((HOST, PORT), timeout=15)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        ctx = ssl.create_default_context()
        if not self.verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.sock = ctx.wrap_socket(raw, server_hostname=HOST)
        self._send("<stream:stream xmlns='jc' o='im.todus.cu' xmlns:stream='x1' v='1.0'>")
        self._wait_for(["<stream:features"], 15)
        auth = base64.b64encode(f"\0{self.phone}\0{self.jwt}".encode()).decode()
        self._send(f"<ah xmlns='ah:ns' e='PLAIN'>{auth}</ah>")
        got = self._wait_for(["<ok", "<not-authorized", "<failure"], 15)
        if "<not-authorized" in got.split("<ok")[-1] or "<failure" in got:
            raise RuntimeError(f"auth XMPP rechazada: {got[-200:]!r}")
        self._send("<stream:stream xmlns='jc' o='im.todus.cu' xmlns:stream='x1' v='1.0'>")
        self._wait_for(["<stream:features"], 15)
        self._send(f"<iq i='{self._rid()}' t='set'><b1 xmlns='x4'><re>{self.res}</re></b1></iq>")
        self._send("<p/>")
        self.running = True
        threading.Thread(target=self._reader, daemon=True).start()

    @staticmethod
    def _rid(n=12):
        return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(n))

    # ---------- stanza reader ----------
    def _reader(self):
        while self.running:
            try:
                chunk = self._recv_some(0.5)
            except OSError:
                break
            except Exception:
                continue
            if chunk:
                self.buf += chunk
                self._drain()
            # keepalive whitespace
        self.log("[xmpp] reader termina")

    def _drain(self):
        # extraer elementos completos <m ...>...</m> e <iq ...>...</iq> y <presence...>
        while True:
            b = self.buf
            m = re.search(r"<(m|iq|presence)\b", b)
            if not m:
                if len(b) > 200000:
                    self.buf = ""
                return
            if m.start() > 0:
                b = b[m.start():]
                self.buf = b
            tag = m.group(1)
            # self-closing?
            end = b.find(">")
            if end < 0:
                return
            head = b[:end + 1]
            if tag == "presence" or head.endswith("/>"):
                elem = head
                self.buf = b[end + 1:]
                self._dispatch(tag, elem)
                continue
            close = f"</{tag}>"
            c = b.find(close)
            if c < 0:
                return
            elem = b[:c + len(close)]
            self.buf = b[c + len(close):]
            self._dispatch(tag, elem)

    def _dispatch(self, tag, elem):
        if tag == "iq":
            mid = re.search(r"\bi=['\"]([^'\"]+)['\"]", elem)
            if mid and mid.group(1) in self.iq_waiters:
                self.iq_waiters[mid.group(1)].append(elem)
                return
            if mid and mid.group(1) in self.iq_futures:
                fut = self.iq_futures.pop(mid.group(1))
                if not fut.done():
                    fut.set_result(elem)
                return
            self.inbox.append(("iq", elem))
        elif tag == "m":
            self.inbox.append(("m", elem))
            body = self.body_of(elem)
            # toDus usa o='<destinatario>' y f='<remitente>' (o a veces solo o)
            fro = re.search(r"\bf=['\"]([^'\"]+)['\"]", elem) or re.search(r"\bo=['\"]([^'\"]+)['\"]", elem)
            if body is not None and self.on_message:
                try:
                    self.on_message(body, fro.group(1) if fro else "", elem)
                except Exception as e:
                    self.log(f"[xmpp] on_message error: {e!r}")
        elif tag == "presence":
            self.inbox.append(("presence", elem))

    @staticmethod
    def body_of(elem: str):
        mb = re.search(r"<b\b[^>]*>(.*?)</b>", elem, re.S)
        if not mb:
            return None
        return xml_unescape(mb.group(1))

    # ---------- API ----------
    def send_message(self, to_jid: str, body: str):
        self._send(f"<m o='{to_jid}' t='c' i='{self._rid(16)}' xmlns='jc'><k xmlns='x8'/><b>{xml_escape(body)}</b></m>")

    def iq(self, payload: str, to: str = None, typ="get", timeout=15.0):
        rid = self._rid(10)
        self.iq_waiters[rid] = []
        attrs = f"i='{rid}' t='{typ}'"
        if to:
            attrs += f" to='{to}'"
        self._send(f"<iq {attrs}>{payload}</iq>")
        end = time.time() + timeout
        while time.time() < end:
            if self.iq_waiters.get(rid):
                return self.iq_waiters.pop(rid)[0]
            time.sleep(0.05)
        self.iq_waiters.pop(rid, None)
        raise TimeoutError("iq timeout")

    def iq_send(self, payload: str, to: str = None, typ="get") -> concurrent.futures.Future:
        """Envia un IQ y devuelve un Future (lo resuelve el hilo lector)."""
        rid = self._rid(10)
        fut = concurrent.futures.Future()
        self.iq_futures[rid] = fut
        attrs = f"i='{rid}' t='{typ}'"
        if to:
            attrs += f" to='{to}'"
        try:
            self._send(f"<iq {attrs}>{payload}</iq>")
        except Exception as e:
            self.iq_futures.pop(rid, None)
            fut.set_exception(e)
        return fut

    def turn_credentials(self):
        res = self.iq("<query xmlns='todus:turn:cred'/>", to=f"{self.phone}@im.todus.cu")
        return res

    def close(self):
        self.running = False
        try:
            self._send("</stream:stream>")
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


if __name__ == "__main__":
    import sys
    uso = (
        "uso:\n"
        "  python xproto.py registrar NUMERO                 -> pide el SMS\n"
        "  python xproto.py confirmar NUMERO RESERVE_TOKEN CODIGO  -> confirma y da el password real\n"
        "  python xproto.py test NUMERO PASSWORD             -> prueba login + conexion XMPP con ese password\n"
    )
    if len(sys.argv) < 2:
        raise SystemExit(uso)
    cmd = sys.argv[1]

    if cmd == "registrar":
        if len(sys.argv) != 3:
            raise SystemExit(uso)
        phone = sys.argv[2]
        token = request_code(phone)
        print("SMS enviado. guarda este reserve_token para el siguiente paso:")
        print(token)

    elif cmd == "confirmar":
        if len(sys.argv) != 5:
            raise SystemExit(uso)
        phone, token, code = sys.argv[2], sys.argv[3], sys.argv[4]
        password = validate_code(phone, token, code)
        print("password real (guardalo como XPROTO_SECRET en el .env):")
        print(password)

    elif cmd == "test":
        if len(sys.argv) != 4:
            raise SystemExit(uso)
        phone, password = _normalize_phone(sys.argv[2]), sys.argv[3]
        jwt = auth_token(phone, password)
        print("jwt len", len(jwt), "phone", phone)
        x = TodusXmpp(phone, jwt, res_suffix="_Server")
        print("full jid", x.full_jid)
        x.connect()
        print("conectado")
        time.sleep(1)
        try:
            res = x.turn_credentials()
            print("TURN IQ:", res[:2000])
        except Exception as e:
            print("TURN IQ ERR:", repr(e))
        time.sleep(1)
        print("inbox:", x.inbox[:5])
        x.close()

    else:
        raise SystemExit(uso)