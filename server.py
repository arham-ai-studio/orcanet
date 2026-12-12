#!/usr/bin/env python3
"""OrcaNet - coordination server (control plane) + UDP relay.

Clean-room remake inspired by how mesh VPNs work publicly:
devices register a WireGuard public key, get a 100.64.x.x address,
discover peers + endpoints, and fall back to a relay when direct
UDP cannot reach. Stdlib only - no dependencies.
"""
import glob, hashlib, hmac, json, os, secrets, shutil, socket, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ONLINE_WINDOW = 90  # seconds since last heartbeat


class Store:
    def __init__(self, path=None):
        self.path = path
        self.lock = threading.Lock()
        self.devices = {}  # id -> device dict
        self.accounts = {}  # email -> {salt, pw_hash, token_hash, created}  (password kabhi plain nahi)
        self.networks = {"default": {"name": "default", "created": time.time()}}
        self.next_host = 2  # 100.64.0.2, .3, ...
        if path and not os.path.exists(path):
            latest = os.path.join(os.path.dirname(os.path.abspath(path)), "backups", "latest.json")
            if os.path.exists(latest):
                shutil.copyfile(latest, path)
        if path and os.path.exists(path):
            with open(path) as f:
                data = json.load(f)
            self.devices = data.get("devices", {})
            self.accounts = data.get("accounts", {})
            self.networks.update(data.get("networks", {}))
            self.next_host = data.get("next_host", 2)

    def save(self):
        if not self.path:
            return
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"devices": self.devices, "accounts": self.accounts, "networks": self.networks, "next_host": self.next_host}, f, indent=2)
        os.replace(tmp, self.path)

    def backup_once(self, backup_dir=None, keep=60):
        """Copy state into backups/ with timestamp; keep newest `keep`."""
        if not self.path:
            return None
        backup_dir = backup_dir or os.path.join(os.path.dirname(os.path.abspath(self.path)), "backups")
        os.makedirs(backup_dir, exist_ok=True)
        self.save()
        stamp = time.strftime("%Y%m%d-%H%M%S")
        dest = os.path.join(backup_dir, f"whalescale-{stamp}.json")
        shutil.copyfile(self.path, dest)
        shutil.copyfile(self.path, os.path.join(backup_dir, "latest.json"))
        old = sorted(glob.glob(os.path.join(backup_dir, "whalescale-*.json")))[:-keep]
        for f in old:
            os.remove(f)
        return dest

    def backup_loop(self, interval=60):
        while True:
            time.sleep(interval)
            try:
                self.backup_once()
            except Exception:
                pass

    # --- Accounts (Tailscale jaisa: login account ki devices sirf usi ko dikhen) ---
    def _pw_hash(self, password, salt):
        return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()

    def signup(self, email, password):
        email = (email or "").strip().lower()
        if "@" not in email or len(password or "") < 6:
            raise ValueError("email sahi likho, password kam az kam 6 characters")
        with self.lock:
            if email in self.accounts:
                raise ValueError("account pehle se hai, login karo")
            salt = secrets.token_hex(16)
            token = secrets.token_urlsafe(32)
            self.accounts[email] = {"salt": salt, "pw_hash": self._pw_hash(password, salt),
                                    "token_hash": hashlib.sha256(token.encode()).hexdigest(),
                                    "created": time.time()}
            self.save()
            return email, token

    def login(self, email, password):
        email = (email or "").strip().lower()
        acc = self.accounts.get(email)
        if not acc or not hmac.compare_digest(acc["pw_hash"], self._pw_hash(password or "", acc["salt"])):
            raise ValueError("email ya password galat hai")
        token = secrets.token_urlsafe(32)
        with self.lock:
            acc["token_hash"] = hashlib.sha256(token.encode()).hexdigest()
            self.save()
        return email, token

    def account_by_token(self, token):
        if not token:
            return None
        h = hashlib.sha256(token.encode()).hexdigest()
        for email, acc in self.accounts.items():
            if hmac.compare_digest(acc["token_hash"], h):
                return email
        return None

    def create_network(self, name=None):
        with self.lock:
            code = "WS-" + secrets.token_hex(3).upper()
            self.networks[code] = {"name": name or code, "created": time.time()}
            self.save()
            return code

    def register(self, name, public_key, endpoint=None, network_code=None, account=None):
        network = network_code or "default"
        if network not in self.networks:
            raise ValueError("unknown network code")
        with self.lock:
            for d in self.devices.values():
                if d["public_key"] == public_key:
                    d["name"] = name or d["name"]
                    d["endpoint"] = endpoint or d.get("endpoint")
                    d["network"] = network
                    if account:
                        d["account"] = account
                    d["last_seen"] = time.time()
                    self.save()
                    return d, None  # existing device, token unchanged
            host = self.next_host
            self.next_host += 1
            ip = f"100.64.{host // 256}.{host % 256}"
            token = secrets.token_urlsafe(32)
            d = {
                "id": secrets.token_hex(8),
                "name": name or "device",
                "public_key": public_key,
                "ip": ip,
                "endpoint": endpoint, "network": network, "account": account,
                "token_hash": hashlib.sha256(token.encode()).hexdigest(),
                "created": time.time(),
                "last_seen": time.time(),
            }
            self.devices[d["id"]] = d
            self.save()
            return d, token

    def by_token(self, token):
        if not token:
            return None
        h = hashlib.sha256(token.encode()).hexdigest()
        for d in self.devices.values():
            if hmac.compare_digest(d["token_hash"], h):
                return d
        return None

    def peers_for(self, me):
        now = time.time()
        return [
            {
                "name": d["name"], "ip": d["ip"], "public_key": d["public_key"],
                "endpoint": d.get("endpoint"),
                "online": now - d["last_seen"] < ONLINE_WINDOW,
            }
            for d in self.devices.values() if d["id"] != me["id"] and (
                (me.get("account") and d.get("account") == me["account"])
                or (not me.get("account") and not d.get("account")
                    and d.get("network","default") == me.get("network","default")))
        ]


class Relay(threading.Thread):
    """DERP-style fallback: forwards opaque (WireGuard-encrypted) UDP
    packets between registered public keys. The relay never sees plaintext.
    Packet: b'WSREG' + pubkey_b64           -> register sender address
            b'WS1' + dest_pubkey_b64 + data -> forward data to dest
    """
    def __init__(self, port):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", port))
        self.port = self.sock.getsockname()[1]
        self.addrs = {}  # pubkey_b64 -> (ip, port)

    def handle_packet(self, data, addr):
        """Returns (payload, dest_addr) to forward, or None."""
        if data.startswith(b"WSREG") and len(data) >= 49:
            self.addrs[data[5:49].decode(errors="ignore")] = addr
            return None
        if data.startswith(b"WS1") and len(data) > 47:
            dest = data[3:47].decode(errors="ignore")
            if dest in self.addrs:
                return data[47:], self.addrs[dest]
        return None

    def run(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(65535)
            except OSError:
                return
            out = self.handle_packet(data, addr)
            if out:
                self.sock.sendto(out[0], out[1])


DASHBOARD = """<!doctype html><title>OrcaNet</title>
<meta name=viewport content="width=device-width,initial-scale=1">
<style>body{font-family:system-ui;background:#fff;color:#000;max-width:720px;margin:40px auto;padding:0 20px}
h1{font-size:34px}table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid #ddd;padding:10px;text-align:left}
.on{color:#0a7d2c;font-weight:600}.off{color:#999}code{background:#f2f2f2;padding:2px 6px;border-radius:6px}</style>
<h1>🐋 OrcaNet</h1><p>Your private mesh network. Devices:</p>
<table><tr><th>Device</th><th>OrcaNet IP</th><th>Status</th></tr>__ROWS__</table>
<p style=color:#666>Connect a device: <code>python3 client.py register --server URL --name my-pc</code></p>"""


def make_handler(store):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send_json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def body_json(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")

        def auth(self):
            h = self.headers.get("Authorization", "")
            return store.by_token(h[7:] if h.startswith("Bearer ") else None)

        def do_GET(self):
            if self.path == "/health":
                return self.send_json(200, {"ok": True, "service": "orcanet"})
            if self.path == "/api/ad":
                return self.send_json(200, {
                    "text": os.environ.get("ORCANET_AD_TEXT", "OrcaNet is free forever"),
                    "url": os.environ.get("ORCANET_AD_URL", "")})
            if self.path == "/api/whoami":
                return self.send_json(200, {"ip": self.client_address[0]})
            if self.path == "/api/peers":
                me = self.auth()
                if not me:
                    return self.send_json(401, {"error": "bad token"})
                return self.send_json(200, {"self": {"name": me["name"], "ip": me["ip"]},
                                            "peers": store.peers_for(me)})
            if self.path == "/":
                # Privacy: devices ki list public nahi, sirf account login ke baad app me dikhti hai
                body = DASHBOARD.replace("__ROWS__",
                    "<tr><td colspan=3>Apni devices dekhne ke liye OrcaNet app me apne account se login karo</td></tr>").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                return self.wfile.write(body)
            return self.send_json(404, {"error": "not found"})

        def do_POST(self):
            try:
                data = self.body_json()
            except Exception:
                return self.send_json(400, {"error": "bad json"})
            if self.path in ("/api/signup", "/api/login"):
                try:
                    fn = store.signup if self.path == "/api/signup" else store.login
                    email, token = fn(data.get("email"), data.get("password"))
                except ValueError as e:
                    return self.send_json(400, {"error": str(e)})
                return self.send_json(200, {"email": email, "account_token": token})
            if self.path == "/api/networks":
                code = store.create_network(data.get("name"))
                return self.send_json(200, {"network_code": code})
            if self.path == "/api/register":
                name, pk = data.get("name"), data.get("public_key")
                if not pk or len(pk) != 44:
                    return self.send_json(400, {"error": "public_key must be 44-char base64"})
                try:
                    account = store.account_by_token(data.get("account_token"))
                    d, token = store.register(name, pk, data.get("endpoint"), data.get("network_code"), account)
                except ValueError as e:
                    return self.send_json(400, {"error": str(e)})
                out = {"id": d["id"], "name": d["name"], "ip": d["ip"], "network": d.get("network","default")}
                if token:
                    out["token"] = token
                return self.send_json(200, out)
            if self.path == "/api/heartbeat":
                me = self.auth()
                if not me:
                    return self.send_json(401, {"error": "bad token"})
                me["last_seen"] = time.time()
                if data.get("endpoint"):
                    me["endpoint"] = data["endpoint"]
                store.save()
                return self.send_json(200, {"ok": True, "peers": store.peers_for(me)})
            return self.send_json(404, {"error": "not found"})

    return H


def make_server(port=8080, db_path=None, relay_port=None):
    store = Store(db_path)
    httpd = ThreadingHTTPServer(("0.0.0.0", port), make_handler(store))
    relay = Relay(relay_port if relay_port is not None else port + 1)
    relay.start()
    return httpd, relay, store


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    db = os.environ.get("ORCANET_DB", os.path.join(os.path.dirname(__file__), "orcanet.json"))
    httpd, relay, store = make_server(port, db)
    threading.Thread(target=store.backup_loop, args=(60,), daemon=True).start()
    print("Auto-backup: every 60s -> backups/ (latest.json + timestamped, keep 60)")
    print(f"OrcaNet server on http://0.0.0.0:{port}  relay UDP :{relay.port}")
    httpd.serve_forever()
