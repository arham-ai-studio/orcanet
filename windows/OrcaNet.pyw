#!/usr/bin/env python3
"""Orca Net for Windows - one-click mesh VPN client.
Free / $0 build: Python stdlib GUI + official WireGuard for Windows
(free) tunnel service. No paid anything."""
import base64, glob, urllib.error, hashlib, hmac, http.server, importlib.util, json, os, platform, secrets, shutil, socket, subprocess, sys, threading, time, urllib.request, webbrowser

APP_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "OrcaNet")
STATE_PATH = os.path.join(APP_DIR, "state.json")
CONF_PATH = os.path.join(APP_DIR, "Orca Net.conf")
LOG_PATH = os.path.join(APP_DIR, "orcanet.log")
LISTEN_PORT = 51820
DEFAULT_SERVER = "https://xyrodev.pythonanywhere.com"
APP_NAME = "Orca Net"
TUNNEL_NAME = "Orca Net"
LEGACY_TUNNEL_NAME = "OrcaNet"
APP_VERSION = "2.4"
DOWNLOAD_PAGE = "https://arham-ai-studio.github.io/orcanet/"
WG_CANDIDATES = [
    r"C:\Program Files\WireGuard\wireguard.exe",
    r"C:\Program Files (x86)\WireGuard\wireguard.exe",
]

# --- Single instance: aik waqt me sirf aik Orca Net (Boss order) ---
_MUTEX_HANDLE = None
def acquire_single_instance():
    """Windows named mutex. True = ye pehla instance hai, chalo.
    False = Orca Net pehle se chal raha hai (window samne lao, ye band)."""
    global _MUTEX_HANDLE
    if os.name != "nt":
        return True
    import ctypes
    kernel32 = ctypes.windll.kernel32
    # Local\ = sirf is user session me aik instance, dusre user ko block nahi
    _MUTEX_HANDLE = kernel32.CreateMutexW(None, False, "Local\\OrcaNetSingleInstance")
    if kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
        user32 = ctypes.windll.user32
        hwnd = user32.FindWindowW(None, APP_NAME) or user32.FindWindowW(None, "OrcaNet")
        if hwnd:
            user32.ShowWindow(hwnd, 9)  # SW_RESTORE (tray se wapis)
            user32.SetForegroundWindow(hwnd)
        return False
    return True

def _restrict_acl(path):
    """File/folder sirf current user parhe — token/private key mehfooz."""
    if os.name != "nt":
        try: os.chmod(path, 0o700 if os.path.isdir(path) else 0o600)
        except Exception: pass
        return
    user = os.environ.get("USERNAME")
    if not user:
        return
    try:
        subprocess.run(["icacls", path, "/inheritance:r",
                        "/grant:r", f"{user}:(OI)(CI)F" if os.path.isdir(path) else f"{user}:F"],
                       capture_output=True, timeout=15,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception:
        pass

def ensure_app_dir():
    """Aik hi install/data jagah: APPDATA/OrcaNet, sirf current user."""
    os.makedirs(APP_DIR, exist_ok=True)
    _restrict_acl(APP_DIR)
    return APP_DIR

def write_log_file(msg):
    """Activity log file me save — password kabhi log nahi hota."""
    try:
        ensure_app_dir()
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(f"[{stamp}] {msg}\n")
    except Exception:
        pass

def load_state():
    """Device identity reuse: same key = same device, nayi entry nahi."""
    ensure_app_dir()
    if os.path.exists(STATE_PATH):
        try:
            state = json.load(open(STATE_PATH))
            if len(state.get("private_key", "")) == 44 and len(state.get("public_key", "")) == 44:
                state.pop("password", None); state.pop("pw", None)  # password kabhi save nahi
                return state
        except Exception:
            pass
        # Corrupt state: purani file mehfooz rakho, nayi identity banao
        try: os.replace(STATE_PATH, STATE_PATH + ".corrupt")
        except Exception: pass
    priv, pub = keypair()
    state = {"private_key": priv, "public_key": pub}
    save_state(state)
    return state

def save_state(state):
    ensure_app_dir()
    clean = {k: v for k, v in state.items() if k not in ("password", "pw")}
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(clean, f, indent=2)
    os.replace(tmp, STATE_PATH)  # atomic: aadhi file kabhi nahi
    _restrict_acl(STATE_PATH)

# --- X25519 WireGuard keys (pure python) ---
_P = 2**255 - 19
def _x25519(scalar):
    k = bytearray(scalar); k[0] &= 248; k[31] &= 127; k[31] |= 64
    n = int.from_bytes(k, "little")
    x1, x2, z2, x3, z3, swap = 9, 1, 0, 9, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1; swap ^= bit
        if swap: x2, x3 = x3, x2; z2, z3 = z3, z2
        swap = bit
        A = (x2 + z2) % _P; AA = A * A % _P; B = (x2 - z2) % _P; BB = B * B % _P
        E = (AA - BB) % _P; C = (x3 + z3) % _P; D = (x3 - z3) % _P
        DA = D * A % _P; CB = C * B % _P
        x3 = (DA + CB) ** 2 % _P; z3 = x1 * (DA - CB) ** 2 % _P
        x2 = AA * BB % _P; z2 = E * (AA + 121665 * E) % _P
    if swap: x2, x3 = x3, x2; z2, z3 = z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")

def keypair():
    priv = bytearray(secrets.token_bytes(32))
    priv[0] &= 248; priv[31] &= 127; priv[31] |= 64
    return (base64.b64encode(bytes(priv)).decode(),
            base64.b64encode(_x25519(bytes(priv))).decode())

# --- server API ---
def api(server, path, data=None, token=None):
    server = (server or "").strip()
    if not (server.startswith("https://")
            or server.startswith("http://127.0.0.1")
            or server.startswith("http://localhost")):
        raise RuntimeError("Server must use HTTPS for security.")
    req = urllib.request.Request(
        server.rstrip("/") + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})},
        method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read() or b"{}").get("error") or f"Server error {e.code}"
        except Exception:
            msg = f"Server error {e.code}"
        raise RuntimeError(msg)
    except (TimeoutError, socket.timeout):
        raise RuntimeError("Server is taking too long. Please try again.")
    except urllib.error.URLError as e:
        if isinstance(e.reason, (TimeoutError, socket.timeout)) or "timed out" in str(e.reason).lower():
            raise RuntimeError("Server is taking too long. Please try again.")
        raise RuntimeError("Could not reach the server. Check your internet, wait 30 seconds, then try again.")

def version_tuple(v):
    """'1.10.2' -> (1, 10, 2). Ghalat hissa 0 samjho, crash kabhi nahi."""
    parts = []
    for p in str(v or "").strip().lstrip("vV").split("."):
        digits = "".join(c for c in p if c.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts) or (0,)

def is_newer(latest, current=APP_VERSION):
    a, b = version_tuple(latest), version_tuple(current)
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) > b + (0,) * (n - len(b))

def check_update(server):
    """Server se latest version lo. Return (latest, download_url, available)."""
    r = api(server, "/api/version")
    latest = str(r.get("version") or APP_VERSION)
    url = str(r.get("download_url") or DOWNLOAD_PAGE)
    if not url.startswith("https://"):
        url = DOWNLOAD_PAGE  # sirf HTTPS download page khulega
    return latest, url, is_newer(latest)

def can_connect(account_token):
    """Login ke baghair Connect kabhi nahi (Boss order v1.8)."""
    return bool(account_token)

def parse_tunnel_state(sc_output):
    """sc.exe query output se tunnel state; na mile to None."""
    text = str(sc_output or "").upper()
    if "RUNNING" in text:
        return "running"
    if "STOPPED" in text:
        return "stopped"
    if "START_PENDING" in text or "STOP_PENDING" in text:
        return "pending"
    return None

def tunnel_service_state(name=TUNNEL_NAME):
    """WireGuard tunnel service pehle se hai/chal rahi hai ya nahi.
    Pehle se running ho to install dobara NAHI chalana — warna
    'Tunnel already installed and running' popup ata hai."""
    if os.name != "nt":
        return None
    try:
        r = subprocess.run(["sc.exe", "query", f"WireGuardTunnel${name}"],
                           capture_output=True, text=True, timeout=10,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if r.returncode != 0:
            return None
        return parse_tunnel_state(r.stdout)
    except Exception:
        return None

def register(server, name, network_code=None, account_token=None):
    state = load_state()  # same key har dafa = server par aik hi device
    state["server"] = server
    try:
        endpoint = f"{api(server, '/api/whoami')['ip']}:{LISTEN_PORT}"
    except Exception:
        endpoint = None
    res = api(server, "/api/register",
              {"name": name, "public_key": state["public_key"], "endpoint": endpoint, "network_code": network_code or None, "account_token": account_token})
    state.update({"id": res["id"], "ip": res["ip"], "name": res["name"]})
    if res.get("token"):
        state["token"] = res["token"]
    save_state(state)
    return state

def wg_config(state, peers):
    lines = ["[Interface]", f"PrivateKey = {state['private_key']}",
             f"Address = {state['ip']}/32", f"ListenPort = {LISTEN_PORT}", ""]
    for p in peers:
        lines += ["[Peer]", f"# {p['name']}", f"PublicKey = {p['public_key']}",
                  f"AllowedIPs = {p['ip']}/32"]
        if p.get("endpoint"):
            lines.append(f"Endpoint = {p['endpoint']}")
        lines += ["PersistentKeepalive = 25", ""]
    return "\n".join(lines)

def find_wireguard(candidates=None):
    bundled = bundled_wireguard()
    if bundled:
        return bundled
    for c in (candidates or WG_CANDIDATES):
        if os.path.exists(c):
            return c
    return None

def tunnel_command(wg_exe, action, conf_path=CONF_PATH, name=TUNNEL_NAME):
    if action == "connect":
        return [wg_exe, "/installtunnelservice", conf_path]
    return [wg_exe, "/uninstalltunnelservice", name]

def run_admin(cmd):
    """Run elevated (UAC prompt) - tunnel service needs admin."""
    ps = "Start-Process -Verb RunAs -Wait -FilePath '{}' -ArgumentList {}".format(
        cmd[0], ",".join("'{}'".format(a) for a in cmd[1:]))
    return subprocess.run(["powershell", "-NoProfile", "-Command", ps]).returncode

# --- standalone: bundled WireGuard + embedded server ---
def resource_path(rel):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, rel)

def bundled_wireguard():
    """Extract bundled wireguard.exe (standalone, no separate install)."""
    src = resource_path(os.path.join("vendor", "wireguard.exe"))
    if not os.path.exists(src):
        return None
    dest_dir = os.path.join(ensure_app_dir(), "bin")
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, "wireguard.exe")
    if not os.path.exists(dest) or os.path.getsize(dest) != os.path.getsize(src):
        shutil.copyfile(src, dest)
    wg = resource_path(os.path.join("vendor", "wg.exe"))
    if os.path.exists(wg):
        shutil.copyfile(wg, os.path.join(dest_dir, "wg.exe"))
    return dest

def start_host_server(port=8080):
    """Run the coordination server inside this exe (standalone host)."""
    try:  # production server already running (scheduled task) -> reuse it
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
            if json.loads(r.read()).get("ok"):
                return None
    except Exception:
        pass
    spec = importlib.util.spec_from_file_location("ws_server", resource_path("server.py"))
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    ensure_app_dir()
    httpd, relay, store = mod.make_server(port=port, db_path=os.path.join(APP_DIR, "orcanet.json"))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    threading.Thread(target=store.backup_loop, args=(60,), daemon=True).start()
    return httpd

# --- Command relay: same-account device (Arham AI) ke commands chalao ---
def _ram_gb():
    try:
        import ctypes
        class MS(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        ms = MS(); ms.dwLength = ctypes.sizeof(MS)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms))
        return round(ms.ullTotalPhys / 1e9, 1), round(ms.ullAvailPhys / 1e9, 1)
    except Exception:
        return None, None

def execute_command(cmd):
    """Allowed commands: specs, storage, processes, screenshot, shell.
    Sirf same-account device bhej sakta hai (server check karta hai),
    har command Activity log me likha jata hai."""
    ctype = str(cmd.get("type") or "").lower()
    arg = str(cmd.get("arg") or "")
    drive = (os.environ.get("SystemDrive", "C:") + "\\") if os.name == "nt" else "/"
    if ctype == "storage":
        u = shutil.disk_usage(drive)
        return json.dumps({"drive": drive, "free_gb": round(u.free/1e9,1),
                           "total_gb": round(u.total/1e9,1),
                           "used_gb": round(u.used/1e9,1)})
    if ctype == "specs":
        total_ram, free_ram = _ram_gb()
        u = shutil.disk_usage(drive)
        return json.dumps({
            "name": socket.gethostname(),
            "os": f"{platform.system()} {platform.release()} {platform.version()}".strip(),
            "processor": platform.processor() or os.environ.get("PROCESSOR_IDENTIFIER", ""),
            "cpu_cores": os.cpu_count(),
            "ram_total_gb": total_ram, "ram_free_gb": free_ram,
            "storage_free_gb": round(u.free/1e9,1),
            "storage_total_gb": round(u.total/1e9,1),
            "app_version": APP_VERSION, "user": os.environ.get("USERNAME", "")})
    if ctype == "processes":
        if os.name == "nt":
            out = subprocess.run(["tasklist", "/FO", "CSV", "/NH"],
                                 capture_output=True, text=True, timeout=30,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
            rows = []
            for line in out.splitlines():
                parts = [x.strip('"') for x in line.split('","')]
                if len(parts) >= 5:
                    rows.append({"name": parts[0], "pid": parts[1], "memory": parts[4]})
            return json.dumps({"count": len(rows), "processes": rows[:80]})
        out = subprocess.run(["ps", "aux"], capture_output=True, text=True, timeout=30).stdout
        return out[:50000]
    if ctype == "screenshot":
        from PIL import ImageGrab
        import io
        img = ImageGrab.grab().convert("RGB")
        if img.width > 960:
            img = img.resize((960, int(img.height * 960 / img.width)))
        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=55)
        return json.dumps({"format": "jpeg", "width": img.width, "height": img.height,
                           "base64": base64.b64encode(buf.getvalue()).decode()})
    if ctype == "shell":
        if not arg.strip():
            raise ValueError("shell command is empty")
        r = subprocess.run(arg, shell=True, capture_output=True, text=True,
                           timeout=60,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return json.dumps({"command": arg, "returncode": r.returncode,
                           "stdout": (r.stdout or "")[:100000],
                           "stderr": (r.stderr or "")[:20000]})
    raise ValueError(f"unknown command type: {ctype}")

# --- GUI ---
BG="#0a0d12"; CARD="#11151d"; CARD2="#1a2130"; BORDER="#232d3d"; TEXT="#ffffff"; MUTED="#9aa7b8"; ACCENT="#2dd4bf"; ACCENT_D="#14b8a6"; RED="#f87171"; GREEN="#34d399"; PILL_BG="#14532d"
def main():
    if not acquire_single_instance():
        return  # Orca Net pehle se chal raha hai — duplicate tray/server nahi
    ensure_app_dir()
    import tkinter as tk
    root = tk.Tk(); root.title(APP_NAME); root.geometry("980x760"); root.minsize(900,700)
    try: root.iconbitmap(resource_path("orcanet.ico"))  # taskbar/titlebar logo
    except Exception: pass
    root.configure(bg=BG)
    state = {"s": None, "stop": threading.Event(), "connected": False, "loops": False}
    account = {"token": None, "email": None}

    def card(parent, pady=(0,14)):
        f = tk.Frame(parent, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
        f.pack(fill="x", pady=pady); return f
    def label(parent, text, size=10, color=MUTED, bold=False, pady=(10,4)):
        l = tk.Label(parent, text=text, bg=CARD, fg=color,
                     font=("Segoe UI", size, "bold" if bold else "normal"))
        l.pack(anchor="w", padx=20, pady=pady); return l
    def entry(parent, show=None):
        e = tk.Entry(parent, font=("Segoe UI", 12), bg=CARD2, fg=TEXT, insertbackground=TEXT,
                     relief="flat", show=show or "", highlightbackground=BORDER, highlightthickness=1)
        e.pack(fill="x", padx=20, pady=(0,10), ipady=8); return e
    def btn(parent, text, cmd, primary=False, size=11):
        b = tk.Button(parent, text=text, font=("Segoe UI", size, "bold"),
                      bg=ACCENT if primary else CARD, fg="#04211c" if primary else ACCENT,
                      activebackground=ACCENT_D if primary else CARD2, activeforeground=TEXT,
                      relief="flat", cursor="hand2", command=cmd,
                      highlightbackground=ACCENT if not primary else ACCENT, highlightthickness=1)
        return b

    # Header: logo + title + Connected pill with IP (pic wali look)
    head = tk.Frame(root, bg=BG); head.pack(fill="x", padx=28, pady=(12,2))
    tk.Label(head, text="🐋", font=("Segoe UI", 24), bg=BG, fg=ACCENT).pack(side="left", padx=(0,10))
    tk.Label(head, text=APP_NAME, font=("Segoe UI", 26, "bold"), bg=BG, fg=TEXT).pack(side="left")
    pill = tk.Label(head, text="● Disconnected", font=("Segoe UI", 11, "bold"),
                    bg=CARD2, fg=MUTED, padx=16, pady=7)
    pill.pack(side="left", padx=18, pady=8)
    ip_label = tk.Label(head, text="", font=("Segoe UI", 12), bg=BG, fg=MUTED)
    ip_label.pack(side="left", pady=8)
    tk.Frame(root, bg=BORDER, height=1).pack(fill="x", padx=28, pady=(6,10))

    # Two columns: left Account + This Device, right Devices
    body = tk.Frame(root, bg=BG); body.pack(fill="both", expand=True, padx=28)
    left = tk.Frame(body, bg=BG, width=400); left.pack(side="left", fill="y", padx=(0,20))
    left.pack_propagate(False)
    right = tk.Frame(body, bg=BG); right.pack(side="left", fill="both", expand=True)

    # Activity log card: kya hua, kis ne kia — time ke sath (Boss order)
    log_card = tk.Frame(right, bg=CARD, highlightbackground=BORDER, highlightthickness=1)
    log_card.pack(side="bottom", fill="x", pady=(14,0))
    tk.Label(log_card, text="☰  Activity log", font=("Segoe UI", 13, "bold"),
             bg=CARD, fg=TEXT).pack(anchor="w", padx=20, pady=(12,6))
    activity = tk.Text(log_card, height=7, bg=CARD2, fg=MUTED, font=("Consolas", 10),
                       relief="flat", wrap="word", state="disabled",
                       highlightbackground=BORDER, highlightthickness=1)
    activity.pack(fill="x", padx=20, pady=(0,14))
    activity.tag_config("red", foreground=RED)
    activity.tag_config("green", foreground=GREEN)
    activity.tag_config("muted", foreground=MUTED)
    known_online = set()
    def add_log(msg, color=MUTED):
        """Screen log + file log. Password kabhi yahan nahi ata."""
        stamp = time.strftime("%H:%M:%S")
        tag = "red" if color == RED else "green" if color == GREEN else "muted"
        try:
            activity.config(state="normal")
            activity.insert("end", f"[{stamp}] {msg}\n", tag)
            activity.see("end")
            activity.config(state="disabled")
        except Exception:
            pass
        write_log_file(msg)

    # Account card
    ac = card(left)
    label(ac, "◉  Account", 15, TEXT, True, (12,4))
    auth_form = tk.Frame(ac, bg=CARD); auth_form.pack(fill="x")
    label(auth_form, "Email", pady=(4,4)); email_e = entry(auth_form)
    label(auth_form, "Password", pady=(0,4)); pass_e = entry(auth_form, show="*")
    logged_in = tk.Frame(ac, bg=CARD)  # login ke baad fields hat jayengi
    label(logged_in, "Logged in as", 11, MUTED, False, (4,0))
    logged_label = tk.Label(logged_in, text="", bg=CARD, fg=TEXT,
                            font=("Segoe UI", 14, "bold"), wraplength=340, justify="left")
    logged_label.pack(anchor="w", padx=20, pady=(0,10))
    def do_logout():
        was_connected = state.get("connected")
        account["token"] = account["email"] = None
        pass_e.delete(0, "end")
        logged_in.pack_forget()
        auth_form.pack(fill="x")
        # Login ke baghair Connect band (Boss order)
        connect_btn.config(state="disabled", text="Login first")
        disconnect_btn.config(state="disabled")
        refresh_btn.config(state="disabled")
        conn_note.config(text="Login first", fg=MUTED)
        say("Logged out. Login first.")
        if was_connected:
            start_disconnect()
    logout_btn = btn(logged_in, "Logout", do_logout)
    logout_btn.pack(anchor="e", padx=20, pady=(0,16), ipady=7, ipadx=22)
    # Status ACCOUNT card ke andar (galat password yahin red dikhega)
    log = tk.Label(ac, text="", bg=CARD, fg=MUTED, font=("Segoe UI", 11, "bold"),
                   wraplength=350, justify="left")
    log.pack(anchor="w", padx=20, pady=(0,16))
    def say(msg, color=MUTED):
        log.config(text=msg, fg=color)
        add_log(msg, color)
    auth_busy = {"on": False}
    def do_auth(path):
        if auth_busy["on"]:
            return  # spam click band
        email, pw = email_e.get().strip(), pass_e.get()
        if "@" not in email or "." not in email.split("@")[-1]:
            say("❌ Enter a valid email, e.g. name@gmail.com", RED); return
        if len(pw) < 6:
            say("❌ Password must be at least 6 characters.", RED); return
        auth_busy["on"] = True
        clicked = login_btn if path.endswith("login") else signup_btn
        for b in (login_btn, signup_btn):
            b.config(state="disabled")
        clicked.config(text="Please wait...")
        say("Connecting to server...")
        def done(msg, color, success=False):
            auth_busy["on"] = False
            login_btn.config(state="normal", text="Login")
            signup_btn.config(state="normal", text="Sign up")
            if success:
                auth_form.pack_forget()  # email/password fields hat gaye
                logged_label.config(text=account["email"] or "")
                logged_in.pack(fill="x")
                if not state.get("connected"):
                    connect_btn.config(state="normal", text="Connect")
                    conn_note.config(text="")
                refresh_btn.config(state="normal" if state.get("connected") else "disabled")
            say(msg, color)
        def work():
            try:
                r = api(server_e.get().strip(), path, {"email": email, "password": pw})
                account["token"], account["email"] = r["account_token"], r["email"]
                msg = ("✅ Account created. Now press Connect." if path.endswith("signup")
                       else f"✅ Logged in as {r['email']}. Now press Connect.")
                root.after(0, lambda m=msg: done(m, GREEN, success=True))
            except Exception as e:
                root.after(0, lambda e=e: done(f"❌ {e}", RED))
        threading.Thread(target=work, daemon=True).start()
    row = tk.Frame(auth_form, bg=CARD); row.pack(fill="x", padx=20, pady=(0,16))
    login_btn = btn(row, "Login", lambda: do_auth("/api/login"), primary=True)
    login_btn.pack(side="left", expand=True, fill="x", ipady=9, padx=(0,6))
    signup_btn = btn(row, "Sign up", lambda: do_auth("/api/signup"))
    signup_btn.pack(side="left", expand=True, fill="x", ipady=9, padx=(6,0))

    # This Device card: PC name + big Connect (storage UI Boss order par hata dia)
    dc = card(left)
    label(dc, "▭  This Device", 12, MUTED, False, (12,0))
    pc_name = socket.gethostname()
    label(dc, pc_name, 16, TEXT, True, (2,6))
    # Connect button PC name ke FORAN neeche — hamesha visible, kabhi kata nahi
    conn_busy = {"on": False}
    connect_btn = btn(dc, "Login first", lambda: start_connect_or_disconnect(), primary=True, size=15)
    connect_btn.config(state="disabled")  # login se pehle Connect NAHI
    connect_btn.pack(fill="x", padx=20, pady=(8,6), ipady=12)
    conn_note = tk.Label(dc, text="Login first", bg=CARD, fg=MUTED, font=("Segoe UI", 10))
    conn_note.pack(pady=(0,6))
    row2 = tk.Frame(dc, bg=CARD); row2.pack(fill="x", padx=20, pady=(0,8))
    disconnect_btn = btn(row2, "Disconnect", lambda: start_disconnect())
    disconnect_btn.pack(side="left", expand=True, fill="x", ipady=6, padx=(0,6))
    refresh_btn = btn(row2, "Refresh peers", lambda: threading.Thread(target=lambda: refresh_peers(), daemon=True).start())
    refresh_btn.pack(side="left", expand=True, fill="x", ipady=6, padx=(6,0))
    disconnect_btn.config(state="disabled")
    refresh_btn.config(state="disabled")
    # Advanced fields default chhupe hue (layout compact, Connect kabhi neeche nahi dhakelta)
    adv = tk.Frame(dc, bg=CARD)
    label(adv, "Device name (PC name)", 9, MUTED, False, (4,2)); name_e = entry(adv); name_e.insert(0, pc_name)
    label(adv, "Server", 9, MUTED, False, (0,2)); server_e = entry(adv); server_e.insert(0, DEFAULT_SERVER)
    label(adv, "Network code (leave empty)", 9, MUTED, False, (0,2)); net_e = entry(adv)
    adv_open = {"on": False}
    def toggle_adv():
        adv_open["on"] = not adv_open["on"]
        if adv_open["on"]:
            adv.pack(fill="x", pady=(0,8)); adv_btn.config(text="Advanced ▴")
            root.geometry("980x880")  # fields khulen to window bara, button phir bhi visible
        else:
            adv.pack_forget(); adv_btn.config(text="Advanced ▾")
            root.geometry("980x760")
    adv_btn = btn(dc, "Advanced ▾", toggle_adv, size=10)
    adv_btn.pack(fill="x", padx=20, pady=(0,12), ipady=5)

    # Devices card (right): naam / IP / Copy / Online dot
    pc = card(right)
    dev_head = tk.Frame(pc, bg=CARD); dev_head.pack(fill="x", padx=20, pady=(18,10))
    tk.Label(dev_head, text="⧉  Devices", font=("Segoe UI", 17, "bold"), bg=CARD, fg=TEXT).pack(side="left")
    online_pill = tk.Label(dev_head, text="0 Online", font=("Segoe UI", 10, "bold"),
                           bg="#134e4a", fg=ACCENT, padx=12, pady=4)
    online_pill.pack(side="left", padx=12)
    peers_frame = tk.Frame(pc, bg=CARD); peers_frame.pack(fill="both", expand=True, padx=20, pady=(0,16))
    def peers_message(text):
        for w in peers_frame.winfo_children():
            w.destroy()
        tk.Label(peers_frame, text=text, bg=CARD, fg=MUTED,
                 font=("Segoe UI", 12), wraplength=420, justify="left").pack(anchor="w", pady=14)
    peers_message("Log in, then press Connect")

    def copy_ip(ip, button):
        root.clipboard_clear(); root.clipboard_append(ip)
        add_log(f"Copied IP: {ip}")
        button.config(text="Copied ✓")
        root.after(1500, lambda: button.config(text="⧉ Copy"))

    def refresh_peers():
        s = state["s"]
        if not s: return []
        peers = api(s["server"], "/api/peers", token=s["token"])["peers"]
        def show():
            for w in peers_frame.winfo_children():
                w.destroy()
            online_pill.config(text=f"{sum(1 for p in peers if p['online']) + 1} Online")
            for p in peers:
                if p["online"] and p["name"] not in known_online:
                    known_online.add(p["name"])
                    add_log(f"Device online: {p['name']} ({p['ip']})", GREEN)
                elif not p["online"] and p["name"] in known_online:
                    known_online.discard(p["name"])
                    add_log(f"Device offline: {p['name']} ({p['ip']})")
            rows = [{"name": s["name"], "ip": s["ip"], "online": True, "you": True}] + peers
            for p in rows:
                r = tk.Frame(peers_frame, bg=CARD); r.pack(fill="x", pady=10)
                tk.Label(r, text="●", font=("Segoe UI", 14), bg=CARD,
                         fg=GREEN if p["online"] else MUTED).pack(side="left", padx=(0,14))
                col = tk.Frame(r, bg=CARD); col.pack(side="left", fill="x", expand=True)
                tk.Label(col, text=p["name"], font=("Segoe UI", 15, "bold"),
                         bg=CARD, fg=TEXT).pack(anchor="w")
                sub = ("You · " if p.get("you") else "· ") + p["ip"] + ("" if p["online"] else " · Offline")
                tk.Label(col, text=sub, font=("Segoe UI", 11), bg=CARD, fg=MUTED).pack(anchor="w")
                cb = btn(r, "⧉ Copy", lambda ip=p["ip"]: None)
                cb.config(command=lambda ip=p["ip"], b=cb: copy_ip(ip, b))
                cb.pack(side="right", ipady=6, ipadx=14)
                tk.Frame(peers_frame, bg=BORDER, height=1).pack(fill="x")
            if not peers:
                tk.Label(peers_frame, text="No other devices yet — install Orca Net on your other PC",
                         bg=CARD, fg=MUTED, font=("Segoe UI", 11),
                         wraplength=420, justify="left").pack(anchor="w", pady=12)
        root.after(0, show); return peers

    def device_info():
        info = {"os": f"{platform.system()} {platform.release()}".strip(),
                "app_version": APP_VERSION}
        try:
            drive = os.environ.get("SystemDrive", "C:") + "\\"
            usage = shutil.disk_usage(drive)
            info["storage_free_gb"] = round(usage.free / 1e9, 1)
            info["storage_total_gb"] = round(usage.total / 1e9, 1)
        except Exception:
            pass
        return info

    def heartbeat_loop():
        while True:
            try:
                s = state["s"]
                ep = f"{api(s['server'], '/api/whoami')['ip']}:{LISTEN_PORT}"
                api(s["server"], "/api/heartbeat",
                    {"endpoint": ep, "info": device_info()}, token=s["token"])
            except Exception:
                pass
            if state["stop"].wait(30):
                return


    def _submit_result(s, payload):
        for attempt in range(4):  # server disconnect par retry, result na khoye
            try:
                return api(s["server"], "/api/command-result", payload, token=s["token"])
            except Exception:
                if attempt == 3:
                    raise
                time.sleep(2 * (attempt + 1))

    def command_loop():
        """Connected par har 5 sec same-account commands poll karo.
        Login ke bagair Connect nahi hota, is liye poll bhi sirf
        Connect ke baad chalta hai (pehla poll foran)."""
        last_err = [0]
        while not state["stop"].is_set():
            try:
                s = state["s"]
                if not s or not s.get("token"):
                    continue
                cmds = api(s["server"], "/api/commands", token=s["token"]).get("commands", [])
                for cmd in cmds:
                    who = f"{cmd.get('sender_name','?')} ({cmd.get('sender_ip','?')})"
                    label = cmd.get("type", "?") + (f": {str(cmd.get('arg'))[:120]}" if cmd.get("arg") else "")
                    root.after(0, lambda w=who, l=label: add_log(f"Command from {w}: {l}"))
                    try:
                        result = execute_command(cmd)
                        _submit_result(s, {"id": cmd["id"], "result": result})
                        root.after(0, lambda w=who, l=label: add_log(f"Command done for {w}: {l}", GREEN))
                    except Exception as e:
                        try:
                            _submit_result(s, {"id": cmd["id"], "result": "", "error": str(e)})
                        except Exception:
                            pass
                        root.after(0, lambda w=who, e=e: add_log(f"Command failed for {w}: {e}", RED))
            except Exception as e:
                if time.time() - last_err[0] > 60:  # error chupao mat, log me dikhao
                    last_err[0] = time.time()
                    root.after(0, lambda e=e: add_log(f"Command poll error: {e}", RED))
            state["stop"].wait(5)

    def _conn_done(text):
        conn_busy["on"] = False
        if text == "Connect" and not can_connect(account.get("token")):
            connect_btn.config(state="disabled", text="Login first")
            conn_note.config(text="Login first", fg=MUTED)
            disconnect_btn.config(state="disabled")
            refresh_btn.config(state="disabled")
            return
        connect_btn.config(state="normal", text=text)
        disconnect_btn.config(state="normal" if state.get("connected") else "disabled")
        refresh_btn.config(state="normal" if state.get("connected") else "disabled")

    def start_connect_or_disconnect():
        if conn_busy["on"]:
            return  # spam click band
        if connect_btn.cget("text") == "Disconnect":
            start_disconnect(); return
        if not can_connect(account.get("token")):
            connect_btn.config(state="disabled", text="Login first")
            conn_note.config(text="Login first", fg=MUTED)
            say("Login first.", RED); return
        conn_busy["on"] = True
        connect_btn.config(state="disabled", text="Please wait...")
        disconnect_btn.config(state="disabled")
        refresh_btn.config(state="disabled")
        say("Connecting to server...")
        root.update_idletasks()  # loading pehle paint ho, request baad me
        threading.Thread(target=connect, daemon=True).start()

    def start_disconnect():
        if conn_busy["on"]:
            return  # spam click band
        conn_busy["on"] = True
        connect_btn.config(state="disabled", text="Please wait...")
        disconnect_btn.config(state="disabled")
        refresh_btn.config(state="disabled")
        say("Disconnecting...")
        root.update_idletasks()
        threading.Thread(target=disconnect, daemon=True).start()

    def connect():
        if not can_connect(account.get("token")):
            root.after(0, lambda: (_conn_done("Connect"), say("Login first.", RED))); return
        wg = find_wireguard()
        if not wg:
            root.after(0, lambda: (_conn_done("Connect"),
                                   say("❌ WireGuard not found — please download the app again.", RED))); return
        try:
            s = register(server_e.get().strip(), name_e.get().strip(), net_e.get().strip() or None, account["token"])
            state["s"] = s
            # Heartbeat + command poll foran shuru (tunnel admin prompt
            # ka wait na kare) — login ho chuka hai, Connect dabaya hai.
            state["stop"].clear()
            if not state["loops"]:
                state["loops"] = True
                threading.Thread(target=heartbeat_loop, daemon=True).start()
                threading.Thread(target=command_loop, daemon=True).start()
            peers = refresh_peers()
            with open(CONF_PATH, "w") as f:
                f.write(wg_config(s, peers))
            _restrict_acl(CONF_PATH)  # private key sirf current user
            # Purana "OrcaNet" tunnel ho to hatao — naam sirf "Orca Net",
            # duplicate adapter (duplicate naam) na bane.
            if tunnel_service_state(LEGACY_TUNNEL_NAME):
                run_admin(tunnel_command(wg, "disconnect", name=LEGACY_TUNNEL_NAME))
            if tunnel_service_state(TUNNEL_NAME) == "running":
                # Pehle se chal raha hai = success. Install dobara chalane se
                # "Tunnel already installed and running" popup ata tha.
                root.after(0, lambda: add_log("Tunnel already running — connected", GREEN))
            else:
                root.after(0, lambda: say("Starting tunnel — click Yes on the Windows admin prompt"))
                run_admin(tunnel_command(wg, "connect"))
            def connected():
                state["connected"] = True
                pill.config(text="● Connected", bg=PILL_BG, fg="#bbf7d0")
                ip_label.config(text=f"· IP: {s['ip']}")
                conn_note.config(text="Connected • Secure mesh active", fg=GREEN)
                _conn_done("Disconnect")
                say(f"✅ Connected as {s['name']} · {s['ip']}", GREEN)
            root.after(0, connected)
        except Exception as e:
            root.after(0, lambda e=e: (_conn_done("Connect"),
                                       say(f"❌ Could not connect: {e}", RED)))

    def disconnect():
        try:
            wg = find_wireguard(); state["stop"].set(); state["loops"] = False
            if wg:
                for _name in (TUNNEL_NAME, LEGACY_TUNNEL_NAME):
                    if tunnel_service_state(_name):
                        run_admin(tunnel_command(wg, "disconnect", name=_name))
            def done():
                state["connected"] = False
                pill.config(text="● Disconnected", bg=CARD2, fg=MUTED)
                ip_label.config(text="")
                conn_note.config(text="" if can_connect(account.get("token")) else "Login first",
                                 fg=MUTED)
                online_pill.config(text="0 Online")
                peers_message("Log in, then press Connect")
                _conn_done("Connect"); say("Disconnected")
            root.after(0, done)
        except Exception as e:
            root.after(0, lambda e=e: (_conn_done("Disconnect"),
                                       say(f"❌ Could not disconnect: {e}", RED)))

    def _log(msg):
        write_log_file(msg)
    try: _log(f"bundled wireguard: {bundled_wireguard()}")
    except Exception as e: _log(f"bundled wireguard FAIL: {e!r}")
    def _autohost():
        try:
            start_host_server(int(os.environ.get("ORCANET_HOST_PORT", "8080")))
            _log("own network server started (background)")
        except Exception as e:
            _log(f"own network server already running / skip: {e!r}")
    threading.Thread(target=_autohost, daemon=True).start()
    def autostart():
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                 r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, f'"{sys.executable}"')
            try: winreg.DeleteValue(key, "OrcaNet")  # purana duplicate autostart hatao
            except Exception: pass
            say("✅ Orca Net will start with Windows in the background", GREEN)
        except Exception as e:
            say(f"Could not enable auto-start: {e}", RED)
    btn(left, "Start with Windows (background)", autostart, size=10).pack(fill="x", pady=(0,10), ipady=6)
    # --- Update option (Boss order): startup auto-check + manual check ---
    update_state = {"url": DOWNLOAD_PAGE, "busy": False}
    def open_update():
        add_log("Opening Orca Net download page for update")
        webbrowser.open(update_state["url"])
    update_btn = btn(left, "⬇ Update available", open_update, primary=True, size=11)
    # update_btn abhi pack nahi: sirf naya version mile to dikhega
    def do_update_check(manual=False):
        if update_state["busy"]:
            return
        update_state["busy"] = True
        if manual:
            check_btn.config(state="disabled", text="Checking...")
        def done(latest, url, available, error=None):
            update_state["busy"] = False
            check_btn.config(state="normal", text=f"Check for updates (v{APP_VERSION})")
            if error:
                if manual:
                    say(f"❌ Could not check for updates: {error}", RED)
                else:
                    add_log(f"Update check failed: {error}", RED)
                return
            update_state["url"] = url
            if available:
                update_btn.config(text=f"⬇ Update available: v{latest} — Download")
                if not update_btn.winfo_ismapped():
                    update_btn.pack(fill="x", pady=(0,10), ipady=8, before=check_btn)
                say(f"⬇ Update available: Orca Net v{latest}. Press the update button to download.", GREEN)
            else:
                update_btn.pack_forget()
                if manual:
                    say(f"✅ Orca Net is up to date (v{APP_VERSION}).", GREEN)
                else:
                    add_log(f"Orca Net is up to date (v{APP_VERSION})")
        def work():
            try:
                latest, url, available = check_update(server_e.get().strip())
                root.after(0, lambda: done(latest, url, available))
            except Exception as e:
                root.after(0, lambda e=e: done(None, None, False, error=e))
        threading.Thread(target=work, daemon=True).start()
    check_btn = btn(left, f"Check for updates (v{APP_VERSION})",
                    lambda: do_update_check(manual=True), size=10)
    check_btn.pack(fill="x", pady=(0,10), ipady=6)
    add_log("Orca Net started")
    do_update_check()  # startup par khud check, naya ho to button ajayega
    # --- Background tray (close = tray, exit = tray menu) ---
    def _tray():
        try:
            import pystray
            from PIL import Image, ImageDraw
            try:
                img = Image.open(resource_path("orcanet.png")).convert("RGBA").resize((64, 64))
            except Exception:
                img = Image.new("RGB", (64, 64), "black")
                d = ImageDraw.Draw(img)
                d.ellipse([8, 20, 56, 48], fill="white")
                d.polygon([(50, 34), (62, 22), (62, 46)], fill="white")
                d.ellipse([18, 30, 24, 36], fill="black")
            def _open(icon, item):
                root.after(0, lambda: (root.deiconify(), root.lift(), root.focus_force()))
            def _exit(icon, item):
                icon.stop()
                root.after(0, root.destroy)
            icon = pystray.Icon(APP_NAME, img, "Orca Net - running in background",
                                menu=pystray.Menu(pystray.MenuItem("Open Orca Net", _open, default=True),
                                                  pystray.MenuItem("Exit", _exit)))
            icon.run()
        except Exception as e:
            _log(f"tray unavailable: {e!r}")
    threading.Thread(target=_tray, daemon=True).start()
    root.protocol("WM_DELETE_WINDOW", root.withdraw)  # X = background, not exit
    root.mainloop()

if __name__ == "__main__":
    main()
