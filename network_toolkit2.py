"""Network Toolkit: port scanner, live host finder, ping, DNS lookup and web check.

The network code at the top has no GUI code, so it can be tested on its own.
The Tkinter app at the bottom is only a window on top of it.
Only scan networks you own or have permission to scan.
"""
import json
import uuid
import csv
import ipaddress
import platform
import queue
import re
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import struct
try:
    import pymssql
except ImportError:
    pymssql = None

try:
    import smbclient
    from smbprotocol.connection import Connection
    from smbprotocol.session import Session
except ImportError:
    smbclient = None

import web_check as wc

import os
import ssl
import tempfile
import ftplib

#import socks
try: import socks 
except ImportError: 
    socks = None

MAX_HOSTS = 4096            # A /20; stops a typo like /8 from scanning 16 million addresses
MAX_PORTS = 10_000
MAX_JOBS = 200_000          # hosts x ports
DEFAULT_TIMEOUT = 0.5

PRESETS = {
    "Well-known (20)": "21,22,23,25,53,80,110,135,139,143,443,445,554,993,995,1433,3306,3389,5432,5900,5901,8000,8080,8443,8554,16992,16993,34567,37777",
    "Web": "80,443,8000,8008,8080,8443",
    "Remote access": "22,23,3389,5900,5901,5985,16992,16993",
    "Cameras & Media": "554,8000,8554,34567,37777",
    "Databases": "1433,1521,3306,5432,6379,27017",
    "Files and printers": "21,139,445,515,631,9100",
    "Ports 1-1024": "1-1024",
}

# getservbyport differs between systems, so the common ones are fixed here
SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb", 515: "printer",
    554: "rtsp", 631: "ipp", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 5901: "vnc-1",
    5985: "winrm", 6379: "redis", 8000: "http-alt", 8008: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 8554: "rtsp-alt", 9100: "jetdirect", 16992: "intel-amt",
    16993: "intel-amt-ssl", 27017: "mongodb", 34567: "dvr-xmeye", 37777: "dahua-dvr",
}

@dataclass(frozen=True)
class FtpEntry:
    name: str
    kind: str       # "dir" or "file"
    size: str
    raw: str

@dataclass(frozen=True)
class OpenPort:
    host: str
    port: int
    service: str


@dataclass(frozen=True)
class LiveHost:
    host: str
    ms: float | None
    name: str

#added 
@dataclass(frozen=True)
class OpenPort:
    host: str
    port: int
    service: str
    banner: str = ""


# --- Parsing user input (no GUI code) ---
def parse_ftp_list(lines):
    """Parse standard UNIX/Windows FTP LIST lines into FtpEntry objects."""
    entries = []
    for line in lines:
        parts = line.split(maxsplit=8)
        if len(parts) >= 9:
            perms, _, _, _, size, _, _, _, name = parts
            if name in (".", ".."):
                continue
            kind = "dir" if perms.startswith("d") else "file"
            entries.append(FtpEntry(name, kind, "-" if kind == "dir" else size, line))
        elif len(parts) >= 4 and "<DIR>" in line:
            name = line.split("<DIR>", 1)[1].strip()
            entries.append(FtpEntry(name, "dir", "-", line))
        else:
            entries.append(FtpEntry(line.strip(), "file", "-", line))
    return sorted(entries, key=lambda e: (0 if e.kind == "dir" else 1, e.name.lower()))



def parse_targets(text):
    """Accepts '192.168.1.0/24', '192.168.1.10-50', '192.168.1.10-192.168.1.20',
    single addresses and host names, separated by commas or spaces."""
    hosts = []
    for part in re.split(r"[,\s]+", text.strip()):
        if not part:
            continue
        if "/" in part:
            network = ipaddress.ip_network(part, strict=False)
            if network.num_addresses > MAX_HOSTS + 2:
                raise ValueError(f"{part} has {network.num_addresses:,} addresses (max {MAX_HOSTS}).")
            found = list(network.hosts()) or [network.network_address]
        elif "-" in part and part.count(".") >= 3:
            start_text, end_text = part.split("-", 1)
            start = ipaddress.IPv4Address(start_text)
            if "." not in end_text:     # Short form: 192.168.1.10-50
                end_text = start_text.rsplit(".", 1)[0] + "." + end_text
            end = ipaddress.IPv4Address(end_text)
            if end < start:
                raise ValueError(f"The range {part} ends before it starts.")
            if int(end) - int(start) >= MAX_HOSTS:
                raise ValueError(f"The range {part} is larger than {MAX_HOSTS} addresses.")
            found = [ipaddress.IPv4Address(n) for n in range(int(start), int(end) + 1)]
        else:
            try:
                found = [ipaddress.ip_address(part)]
            except ValueError:
                if re.fullmatch(r"[\d.]+", part):
                    raise ValueError(f"'{part}' is not a valid IP address.") from None
                found = [part]          # A host name, resolved when connecting
        hosts.extend(str(h) for h in found)
        if len(hosts) > MAX_HOSTS:
            raise ValueError(f"More than {MAX_HOSTS} addresses. Use a smaller range.")
    if not hosts:
        raise ValueError("Enter at least one address, range or network.")
    return list(dict.fromkeys(hosts))   # Remove repeats, keep order


def parse_ports(text):
    """Accepts '22,80,443' and ranges like '8000-8100'."""
    ports = []
    for part in re.split(r"[,\s]+", text.strip()):
        if not part:
            continue
        if "-" in part:
            low, high = (int(x) for x in part.split("-", 1))
        else:
            low = high = int(part)
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"'{part}' is not a valid port or range (1-65535).")
        ports.extend(range(low, high + 1))
    if not ports:
        raise ValueError("Enter at least one port.")
    ports = sorted(set(ports))
    if len(ports) > MAX_PORTS:
        raise ValueError(f"More than {MAX_PORTS} ports.")
    return ports


def service_name(port):
    if port in SERVICES:
        return SERVICES[port]
    try:
        return socket.getservbyport(port)
    except OSError:
        return ""


def sort_key(host):
    try:
        return (0, int(ipaddress.ip_address(host)), host)
    except ValueError:
        return (1, 0, host)

#telnet
def negotiate_telnet(sock, data):
    """Reply WONT/DONT to Telnet IAC option negotiations and strip control bytes."""
    out = bytearray()
    reply = bytearray()
    i = 0
    while i < len(data):
        if data[i] == 255 and i + 2 < len(data):  # IAC (0xFF)
            cmd, opt = data[i + 1], data[i + 2]
            if cmd in (251, 252):      # WILL / WONT -> reply DONT (254)
                reply.extend((255, 254, opt))
            elif cmd in (253, 254):    # DO / DONT -> reply WONT (252)
                reply.extend((255, 252, opt))
            i += 3
        else:
            out.append(data[i])
            i += 1
    if reply:
        try:
            sock.sendall(reply)
        except OSError:
            pass
    return bytes(out)

# --- Network (no GUI code) ---

def grab_banner(sock, host, port):
    """Read the initial greeting sent by the service, or send a minimal HTTP/TLS probe."""
    if port in (443, 465, 636, 853, 990, 992, 993, 995, 8443):
        return grab_tls_info(host, port)
    if port in (139, 445):
        return grab_smb_info(host, port)
    sock.settimeout(1.0)
    try:
        if port in (80, 8000, 8008, 8080):
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        data = sock.recv(512)

        if not data:
            return ""
        #text = data.decode("utf-8", errors="replace")
        text=decode_banner(data)

        if port == 23:
            text_bytes = negotiate_telnet(sock, data)
            # Read login prompt sent after IAC negotiation
            try:
                more = sock.recv(512)
                if more:
                    text_bytes += negotiate_telnet(sock, more)
            except OSError:
                pass
            text = text_bytes.decode("utf-8", errors="replace")
            cleaned = re.sub(r"[^\x20-\x7E\r\n]", "", text).strip()
            return " | ".join(line.strip() for line in cleaned.splitlines() if line.strip())[:80]
        if port in (80, 8000, 8008, 8080):
            for line in text.splitlines():
                if line.lower().startswith("server:"):
                    return line.split(":", 1)[1].strip()[:80]
            return text.splitlines()[0].strip()[:80]
        cleaned = re.sub(r"[^\x20-\x7E\r\n]", "", text).strip()
        return cleaned.splitlines()[0][:80] if cleaned else ""
    except OSError:
        return ""

def grab_tls_info(host, port):
    """Extract TLS version, Common Name (CN) and SANs, supporting legacy TLS devices."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    # Allow legacy TLS versions (TLS 1.0 / 1.1) and weak ciphers on old embedded devices
    try:
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except ValueError:
        pass
    try:
        context.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass

    try:
        with socket.create_connection((host, port), timeout=2.5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                proto = tls.version() or "TLS"
                der_cert = tls.getpeercert(binary_form=True)
                if not der_cert:
                    return f"{proto} (no cert)"
                pem_cert = ssl.DER_cert_to_PEM_cert(der_cert)
                with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tmp:
                    tmp.write(pem_cert)
                    tmp_path = tmp.name
                try:
                    cert = ssl._ssl._test_decode_cert(tmp_path)
                finally:
                    os.remove(tmp_path)

                names = []
                for field in cert.get("subject", ()):
                    for key, value in field:
                        if key == "commonName" and value not in names:
                            names.append(value)
                for kind, value in cert.get("subjectAltName", ()):
                    if kind == "DNS" and value not in names:
                        names.append(value)

                # Fallback to Subject Organization or Issuer if CN/SAN are empty (common on embedded devices)
                # Fallback: collect any available Subject or Issuer field if CN/SAN are empty
                if not names:
                    all_fields = [
                        f"{k}={v}"
                        for rdn in cert.get("subject", ()) + cert.get("issuer", ())
                        for k, v in rdn
                    ]
                    if all_fields:
                        names.append(", ".join(dict.fromkeys(all_fields)))

                cert_str = ", ".join(names[:4]) if names else "empty/self-signed cert"
                return f"{proto} | {cert_str}"
    except OSError:
        return ""

def grab_netbios_info(host):
    """Query UDP 137 NBSTAT to extract NetBIOS machine name and workgroup."""
    query = (
        b"\xa2\x48\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00"
        b"\x00\x21\x00\x01"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(2.0)
            udp.sendto(query, (host, 137))
            data, _ = udp.recvfrom(1024)
        if len(data) < 57:
            return ""
        num_names = data[56]
        names = []
        offset = 57
        for _ in range(num_names):
            if offset + 18 > len(data):
                break
            raw_name = data[offset:offset + 15].decode("ascii", errors="replace").strip()
            name_type = data[offset + 15]
            flags = struct.unpack(">H", data[offset + 16:offset + 18])[0]
            is_group = bool(flags & 0x8000)
            if raw_name and name_type in (0x00, 0x20):
                tag = "Group" if is_group else ("FileSvc" if name_type == 0x20 else "Host")
                entry = f"{raw_name}<{tag}>"
                if entry not in names:
                    names.append(entry)
            offset += 18
        return ", ".join(names[:3])
    except OSError:
        return ""


def grab_smb_info(host, port):
    """Probe TCP 139/445 with an SMB Negotiate packet to detect SMBv1/SMBv2 support."""
    nb_info = grab_netbios_info(host)
    # Minimal SMBv1 + SMBv2 multi-protocol negotiate request
    smb_body = (
        b"\xffSMB\x72\x00\x00\x00\x00\x18\x53\xc8\x00\x00\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\xff\xfe\x00\x00\x00\x00\x00\x22\x00"
        b"\x02NT LM 0.12\x00\x02SMB 2.002\x00\x02SMB 2.???\x00"
    )
    packet = struct.pack(">I", len(smb_body)) + smb_body
    proto = ""
    try:
        with socket.create_connection((host, port), timeout=2.5) as s:
            s.settimeout(2.5)
            s.sendall(packet)
            resp = s.recv(256)
        if len(resp) >= 8:
            magic = resp[4:8]
            if magic == b"\xffSMB":
                proto = "SMBv1 Enabled (HIGH RISK!)"
            elif magic == b"\xfeSMB":
                proto = "SMBv2/v3 Exposed"
    except OSError:
        pass

    parts = [p for p in (proto, nb_info) if p]
    return " | ".join(parts) if parts else "NetBIOS/SMB exposed (no banner)"

def check_port(host, port, timeout=DEFAULT_TIMEOUT):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((host, port)) != 0:
                return None
            return grab_banner(sock, host, port)
        except OSError:
            return None


def scan(hosts, ports, timeout=DEFAULT_TIMEOUT, workers=200, on_open=None, on_progress=None, stop=None):
    """Try every host and port in parallel. Calls on_open(OpenPort) as soon as one is found."""
    jobs = [(h, p) for h in hosts for p in ports]
    if len(jobs) > MAX_JOBS:
        raise ValueError(f"{len(jobs):,} checks is too many (max {MAX_JOBS:,}). Fewer hosts or ports.")
    found, done = [], 0
    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {pool.submit(check_port, h, p, timeout): (h, p) for h, p in jobs}
        for future in as_completed(futures):
            done += 1
            banner = future.result()
            if banner is not None:
                host, port = futures[future]
                item = OpenPort(host, port, service_name(port), banner)
                found.append(item)
                if on_open:
                    on_open(item)
            if on_progress:
                on_progress(done, len(jobs))
            if stop is not None and stop.is_set():
                break
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return sorted(found, key=lambda r: (sort_key(r.host), r.port))


def ping_command(host, timeout=1.0, system=None):
    system = system or platform.system()
    if system == "Windows":
        return ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    if system == "Darwin":
        return ["ping", "-c", "1", "-W", str(int(timeout * 1000)), host]
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout))), host]


def parse_ping_output(output):
    """Return (reachable, ms). Works for Windows and Linux output in any language:
    a real reply always contains 'TTL', and the time is the number before 'ms'."""
    reply = next((line for line in output.splitlines() if "ttl" in line.lower()), None)
    if reply is None:
        return False, None
    match = re.search(r"[=<]\s*([\d.,]+)\s*ms", reply)
    ms = float(match.group(1).replace(",", ".")) if match else None
    return True, ms


def ping(host, timeout=1.0):
    try:
        host = resolve(host)[0]     # Ping the IPv4 address; Windows tries IPv6 first for names
    except (OSError, IndexError):
        return False, None
    try:
        result = subprocess.run(ping_command(host, timeout), capture_output=True, text=True,
                                timeout=timeout + 3, errors="replace")
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False, None
    return parse_ping_output(result.stdout)


def reverse_lookup(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def find_live_hosts(hosts, timeout=1.0, workers=64, names=True, on_live=None, on_progress=None, stop=None):
    """Ping every host in parallel. Some devices block ping, so 'no reply' is not proof it is off."""
    found, done = [], 0
    pool = ThreadPoolExecutor(max_workers=workers)

    def check(host):
        alive, ms = ping(host, timeout)
        return LiveHost(host, ms, reverse_lookup(host) if alive and names else "") if alive else None

    try:
        futures = [pool.submit(check, h) for h in hosts]
        for future in as_completed(futures):
            done += 1
            item = future.result()
            if item:
                found.append(item)
                if on_live:
                    on_live(item)
            if on_progress:
                on_progress(done, len(hosts))
            if stop is not None and stop.is_set():
                break
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return sorted(found, key=lambda r: sort_key(r.host))


def resolve(name):
    """All IPv4 addresses for a host name."""
    infos = socket.getaddrinfo(name, None, socket.AF_INET)
    return sorted({info[4][0] for info in infos}, key=sort_key)


def local_ip():
    """The address this computer uses on the local network. Nothing is sent:
    connecting a UDP socket only picks the outgoing interface."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("10.255.255.255", 1))
            return sock.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def local_network(ip=None):
    return str(ipaddress.ip_network(f"{ip or local_ip()}/24", strict=False))


class TestServer:
    """A tiny server on this computer, so the scanner has a known open port to find."""

    def __init__(self, port=0, host="127.0.0.1"):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(16)
        self.host, self.port = self.sock.getsockname()
        self.connections = 0
        self._running = True
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while self._running:
            try:
                client, _ = self.sock.accept()
            except OSError:
                break
            self.connections += 1
            client.close()

    def close(self):
        self._running = False
        self.sock.close()


def save_csv(path, rows, headers):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        writer.writerows(rows)

def decode_banner(raw_bytes: bytes) -> str:
    # Filter printable ASCII characters (32-126) and newlines to prevent Null-byte truncation
    return "".join(
        chr(b) if (32 <= b <= 126 or b in (10, 13)) else "."
        for b in raw_bytes
    )

# --- GUI ---

def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    bg, panel, text, green, dim = "#0F172A", "#1E293B", "#E2E8F0", "#22C55E", "#94A3B8"

    root = tk.Tk()
    root.title("Network Toolkit")
    root.geometry("980x700")
    root.minsize(860, 600)
    root.configure(bg=bg)
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", background=bg, foreground=text, fieldbackground=panel, font=("Segoe UI", 10))
    style.configure("TFrame", background=bg)
    style.configure("TLabel", background=bg, foreground=text)
    style.configure("Dim.TLabel", foreground=dim)
    style.configure("Title.TLabel", font=("Segoe UI", 16, "bold"), foreground=green)
    style.configure("TNotebook", background=bg, borderwidth=0)
    style.configure("TNotebook.Tab", background=panel, foreground=dim, padding=(14, 6))
    style.map("TNotebook.Tab", background=[("selected", bg)], foreground=[("selected", green)])
    style.configure("TEntry", fieldbackground=panel, foreground=text, insertcolor=text)
    style.configure("TCombobox", fieldbackground=panel, foreground=text, background=panel)
    style.map("TCombobox", fieldbackground=[("readonly", panel)], foreground=[("readonly", text)])
    style.configure("TButton", background=panel, foreground=text, padding=(12, 5))
    style.map("TButton", background=[("active", "#334155"), ("disabled", bg)],
              foreground=[("disabled", "#475569")])
    style.configure("Go.TButton", background="#166534", foreground="white", font=("Segoe UI", 10, "bold"))
    style.map("Go.TButton", background=[("active", "#15803D"), ("disabled", bg)])
    style.configure("Treeview", background=panel, fieldbackground=panel, foreground=text, rowheight=24)
    style.configure("Treeview.Heading", background="#334155", foreground=text, font=("Segoe UI", 10, "bold"))
    style.map("Treeview", background=[("selected", "#166534")])
    style.configure("green.Horizontal.TProgressbar", background=green, troughcolor=panel)

    header = ttk.Frame(root, padding=(14, 10, 14, 0))
    header.pack(fill="x")
    ttk.Label(header, text="Network Toolkit", style="Title.TLabel").pack(side="left")
    me = local_ip()
    ttk.Label(header, text=f"This computer: {me}   Local network: {local_network(me)}",
              style="Dim.TLabel").pack(side="right")
    orig_socket = socket.socket
    proxy_enabled = tk.BooleanVar(value=False)
    proxy_host = tk.StringVar(value="127.0.0.1")
    proxy_port = tk.StringVar(value="9150")

    def apply_proxy(*_args):
        if proxy_enabled.get():
            if socks is None:
                proxy_enabled.set(False)
                messagebox.showerror("Missing Library", "Run: pip install PySocks")
                return
            host = proxy_host.get().strip()
            try:
                port = int(proxy_port.get().strip())
            except ValueError:
                proxy_enabled.set(False)
                messagebox.showerror("Invalid Port", "Proxy port must be a number.")
                return
            socks.set_default_proxy(socks.SOCKS5, host, port, rdns=True)
            socket.socket = socks.socksocket
        else:
            socks.set_default_proxy()
            socket.socket = orig_socket







    proxy_bar = ttk.Frame(root, padding=(10, 2, 10, 6))
    proxy_bar.pack(fill="x")
    ttk.Checkbutton(proxy_bar, text="SOCKS5 Proxy", variable=proxy_enabled, command=apply_proxy).pack(side="left")
    ttk.Label(proxy_bar, text="Host:").pack(side="left", padx=(10, 4))
    ttk.Entry(proxy_bar, textvariable=proxy_host, width=16).pack(side="left")
    ttk.Label(proxy_bar, text="Port:").pack(side="left", padx=(8, 4))
    ttk.Entry(proxy_bar, textvariable=proxy_port, width=6).pack(side="left")
    ttk.Button(proxy_bar, text="Apply", command=apply_proxy).pack(side="left", padx=(8, 0))
    
    tabs = ttk.Notebook(root)
    tabs.pack(fill="both", expand=True, padx=10, pady=10)
    events = queue.Queue()
    jobs = {"stop": threading.Event(), "busy": False}
    test_server = {"server": None}

    def table(parent, columns, widths):
        frame = ttk.Frame(parent)
        tree = ttk.Treeview(frame, columns=columns, show="headings")
        for col, width in zip(columns, widths):
            tree.heading(col, text=col)
            tree.column(col, width=width, anchor="w")
        bar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        tree.pack(side="left", fill="both", expand=True)
        bar.pack(side="right", fill="y")
        return frame, tree

    HISTORY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "toolkit_history.json")
    host_combos = []

    def load_history():
        try:
            with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except OSError:
            return []

    recent_hosts = load_history()

    def save_host(val):
        val = val.strip()
        if not val:
            return
        if val in recent_hosts:
            recent_hosts.remove(val)
        recent_hosts.insert(0, val)
        del recent_hosts[10:]
        for cb in host_combos:
            cb["values"] = recent_hosts
        try:
            with open(HISTORY_FILE, "w", encoding="utf-8") as f:
                json.dump(recent_hosts, f, indent=2)
        except OSError:
            pass

    def field(parent, row, label, value, width=40):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=4, padx=(0, 10))
        var = tk.StringVar(value=value)
        if label in ("Targets", "Network", "Host or IP", "Site", "Host"):
            widget = ttk.Combobox(parent, textvariable=var, values=recent_hosts, width=width)
            host_combos.append(widget)
        else:
            widget = ttk.Entry(parent, textvariable=var, width=width)
        widget.grid(row=row, column=1, sticky="w", pady=4)
        return var
    

    def run_job(target, start_buttons, stop_button):
        """Run network work in a thread. The thread only posts events; the GUI reads them."""
        if jobs["busy"]:
            return
        jobs["busy"] = True
        jobs["stop"].clear()
        for b in start_buttons:
            b.config(state="disabled")
        stop_button.config(state="normal")

        def worker():
            try:
                target()
            except Exception as error:
                events.put(("error", str(error)))
            events.put(("finished", (start_buttons, stop_button)))

        threading.Thread(target=worker, daemon=True).start()

    # Tab 1: port scan
    tab = ttk.Frame(tabs, padding=14)
    tabs.add(tab, text="Port scan")
    form = ttk.Frame(tab)
    form.pack(fill="x")
    targets_var = field(form, 0, "Targets", "127.0.0.1", 46)
    ttk.Label(form, text="e.g. 192.168.1.0/24, 192.168.1.10-50, example.com",
              style="Dim.TLabel").grid(row=0, column=2, sticky="w", padx=10)
    ports_var = field(form, 1, "Ports", PRESETS["Well-known (20)"], 46)
    preset_var = tk.StringVar(value="Well-known (20)")
    preset_box = ttk.Combobox(form, textvariable=preset_var, values=list(PRESETS), state="readonly", width=20)
    preset_box.grid(row=1, column=2, sticky="w", padx=10)
    preset_box.bind("<<ComboboxSelected>>", lambda _: ports_var.set(PRESETS[preset_var.get()]))
    timeout_var = field(form, 2, "Timeout (s)", str(DEFAULT_TIMEOUT), 8)

    buttons = ttk.Frame(tab)
    buttons.pack(fill="x", pady=(8, 6))
    scan_button = ttk.Button(buttons, text="Start scan", style="Go.TButton")
    scan_button.pack(side="left")
    scan_stop = ttk.Button(buttons, text="Stop", state="disabled", command=lambda: jobs["stop"].set())
    scan_stop.pack(side="left", padx=8)
    scan_status = tk.StringVar(value="Ready.")
    ttk.Label(buttons, textvariable=scan_status, style="Dim.TLabel").pack(side="left", padx=10)
    scan_bar = ttk.Progressbar(tab, style="green.Horizontal.TProgressbar", maximum=1)
    scan_bar.pack(fill="x", pady=(0, 8))
    # Tab 1 table definition
    frame, scan_table = table(tab, ["Host", "Port", "Service", "Banner"], [220, 90, 140, 420])
    frame.pack(fill="both", expand=True)
    scan_results = []

    def copy_scan_ip(_=None):
        sel = scan_table.selection()
        if sel:
            ip = str(scan_table.item(sel[0], "values")[0])
            root.clipboard_clear()
            root.clipboard_append(ip)
            scan_status.set(f"Copied to clipboard: {ip}")

    scan_table.bind("<<TreeviewSelect>>", copy_scan_ip)

    def start_scan():
        try:
            hosts = parse_targets(targets_var.get())
            save_host(targets_var.get())

            ports = parse_ports(ports_var.get())
            timeout = float(timeout_var.get().replace(",", "."))
            if not 0.05 <= timeout <= 10:
                raise ValueError("Timeout must be between 0.05 and 10 seconds.")
        except ValueError as error:
            messagebox.showwarning("Check the input", str(error))
            return
        scan_table.delete(*scan_table.get_children())
        scan_results.clear()
        scan_status.set(f"Scanning {len(hosts):,} host(s) x {len(ports):,} port(s)...")
        started = time.perf_counter()

        def work():
            found = scan(hosts, ports, timeout, on_open=lambda item: events.put(("open", item)),
                         on_progress=lambda done, total: events.put(("scan_progress", (done, total))),
                         stop=jobs["stop"])
            events.put(("scan_done", (found, time.perf_counter() - started)))

        run_job(work, [scan_button, sweep_button], scan_stop)

    scan_button.config(command=start_scan)

    # Tab 2: live hosts
    tab = ttk.Frame(tabs, padding=14)
    tabs.add(tab, text="Live hosts")
    form = ttk.Frame(tab)
    form.pack(fill="x")
    sweep_var = field(form, 0, "Network", local_network(me), 46)
    names_var = tk.BooleanVar(value=True)
    ttk.Checkbutton(form, text="Look up names", variable=names_var).grid(row=0, column=2, sticky="w", padx=10)
    ttk.Label(tab, style="Dim.TLabel", text=(
        "Pings every address. Some devices (and Windows PCs by default) do not answer ping, "
        "so a missing host may still be there.")).pack(anchor="w", pady=(4, 0))
    buttons = ttk.Frame(tab)
    buttons.pack(fill="x", pady=(8, 6))
    sweep_button = ttk.Button(buttons, text="Find live hosts", style="Go.TButton")
    sweep_button.pack(side="left")
    sweep_stop = ttk.Button(buttons, text="Stop", state="disabled", command=lambda: jobs["stop"].set())
    sweep_stop.pack(side="left", padx=8)
    sweep_status = tk.StringVar(value="Ready.")
    ttk.Label(buttons, textvariable=sweep_status, style="Dim.TLabel").pack(side="left", padx=10)
    sweep_bar = ttk.Progressbar(tab, style="green.Horizontal.TProgressbar", maximum=1)
    sweep_bar.pack(fill="x", pady=(0, 8))
    frame, sweep_table = table(tab, ["Host", "Ping (ms)", "Name"], [220, 120, 420])
    frame.pack(fill="both", expand=True)
    sweep_results = []

    def copy_live_ip(_=None):
        sel = sweep_table.selection()
        if sel:
            ip = str(sweep_table.item(sel[0], "values")[0])
            root.clipboard_clear()
            root.clipboard_append(ip)
            sweep_status.set(f"Copied to clipboard: {ip}")

    sweep_table.bind("<<TreeviewSelect>>", copy_live_ip)

    def start_sweep():
        try:
            hosts = parse_targets(sweep_var.get())
            save_host(sweep_var.get())
        except ValueError as error:
            messagebox.showwarning("Check the input", str(error))
            return
        sweep_table.delete(*sweep_table.get_children())
        sweep_results.clear()
        sweep_status.set(f"Pinging {len(hosts):,} address(es)...")

        def work():
            found = find_live_hosts(hosts, names=names_var.get(),
                                    on_live=lambda item: events.put(("live", item)),
                                    on_progress=lambda done, total: events.put(("sweep_progress", (done, total))),
                                    stop=jobs["stop"])
            events.put(("sweep_done", found))

        run_job(work, [sweep_button, scan_button], sweep_stop)

    sweep_button.config(command=start_sweep)

    # Tab 3: ping and DNS
    tab = ttk.Frame(tabs, padding=14)
    tabs.add(tab, text="Ping and DNS")
    form = ttk.Frame(tab)
    form.pack(fill="x")
    lookup_var = field(form, 0, "Host or IP", "example.com", 46)
    buttons = ttk.Frame(tab)
    buttons.pack(fill="x", pady=8)
    log = tk.Text(tab, bg=panel, fg=text, insertbackground=text, font=("Consolas", 10), relief="flat",
                  padx=10, pady=8)
    log.pack(fill="both", expand=True)

    def write(block):
        log.insert("end", block + "\n\n")
        log.see("end")

    def background(task):
        threading.Thread(target=lambda: events.put(("log", task())), daemon=True).start()

    def do_ping():
        host = lookup_var.get().strip()
        save_host(lookup_var.get())

        def task():
            alive, ms = ping(host)
            if not alive:
                return f"> ping {host}\n  no reply"
            return f"> ping {host}\n  reply" + (f" in {ms:g} ms" if ms is not None else "")

        background(task)

    def do_resolve():
        name = lookup_var.get().strip()
        save_host(lookup_var.get())

        def task():
            try:
                return f"> resolve {name}\n" + "\n".join(f"  {ip}" for ip in resolve(name))
            except OSError:
                return f"> resolve {name}\n  could not resolve"

        background(task)

    def do_reverse():
        ip = lookup_var.get().strip()
        save_host(lookup_var.get())
        background(lambda: f"> reverse lookup {ip}\n  {reverse_lookup(ip) or 'no name found'}")

    for label, command in [("Ping", do_ping), ("Resolve name", do_resolve), ("Reverse lookup", do_reverse)]:
        ttk.Button(buttons, text=label, command=command).pack(side="left", padx=(0, 8))
    ttk.Button(buttons, text="Clear", command=lambda: log.delete("1.0", "end")).pack(side="right")

    # Tab 4: web check
    tab = ttk.Frame(tabs, padding=14)
    tabs.add(tab, text="Web check")
    form = ttk.Frame(tab)
    form.pack(fill="x")
    web_var = field(form, 0, "Site", "https://example.com", 46)
    ttk.Label(form, text="Only check your own sites.",
              style="Dim.TLabel").grid(row=0, column=2, sticky="w", padx=10)
    buttons = ttk.Frame(tab)
    buttons.pack(fill="x", pady=(8, 6))
    web_button = ttk.Button(buttons, text="Run check", style="Go.TButton")
    web_button.pack(side="left")
    web_status = tk.StringVar(value="Ready.")
    ttk.Label(buttons, textvariable=web_status, style="Dim.TLabel").pack(side="left", padx=10)
    web_score = tk.StringVar(value="")
    score_label = tk.Label(buttons, textvariable=web_score, bg=bg, fg=green, font=("Segoe UI", 16, "bold"))
    score_label.pack(side="right")
    frame, web_table = table(tab, ["", "Area", "Check", "Result"], [40, 120, 220, 520])
    web_table.column("", anchor="center", stretch=False)
    frame.pack(fill="both", expand=True)
    for status, color in [(wc.FAIL, "#F87171"), (wc.WARN, "#FBBF24"), (wc.PASS, "#4ADE80"), (wc.INFO, dim)]:
        web_table.tag_configure(status, foreground=color)
    ttk.Label(tab, text="Select a row to see how to fix it:", style="Dim.TLabel").pack(anchor="w", pady=(8, 2))
    fix_box = tk.Text(tab, height=5, bg=panel, fg=text, font=("Segoe UI", 10), relief="flat", wrap="word",
                      padx=10, pady=6)
    fix_box.pack(fill="x")
    web_result = {"target": None, "findings": []}

    # Tab 5: FTP client
    # Tab 5: FTP client
    tab = ttk.Frame(tabs, padding=14)
    tabs.add(tab, text="FTP client")
    form = ttk.Frame(tab)
    form.pack(fill="x")
    ftp_host_var = field(form, 0, "Host", "127.0.0.1", 24)
    ttk.Label(form, text="Port").grid(row=0, column=2, sticky="w", padx=(10, 4))
    ftp_port_var = tk.StringVar(value="21")
    ttk.Entry(form, textvariable=ftp_port_var, width=6).grid(row=0, column=3, sticky="w")
    ttk.Label(form, text="User").grid(row=0, column=4, sticky="w", padx=(10, 4))
    ftp_user_var = tk.StringVar(value="anonymous")
    ttk.Entry(form, textvariable=ftp_user_var, width=14).grid(row=0, column=5, sticky="w")
    ttk.Label(form, text="Password").grid(row=0, column=6, sticky="w", padx=(10, 4))
    ftp_pass_var = tk.StringVar(value="")
    ttk.Entry(form, textvariable=ftp_pass_var, show="*", width=14).grid(row=0, column=7, sticky="w")

    ftp_tls_var = tk.BooleanVar(value=False)
    ttk.Checkbutton(form, text="FTPS (TLS)", variable=ftp_tls_var).grid(row=0, column=8, sticky="w", padx=(10, 0))

    buttons = ttk.Frame(tab)
    buttons.pack(fill="x", pady=(8, 6))
    ftp_conn_btn = ttk.Button(buttons, text="Connect", style="Go.TButton")
    ftp_conn_btn.pack(side="left")
    ftp_disc_btn = ttk.Button(buttons, text="Disconnect", state="disabled")
    ftp_disc_btn.pack(side="left", padx=(8, 0))
    ftp_up_btn = ttk.Button(buttons, text="Up (..)", state="disabled")
    ftp_up_btn.pack(side="left", padx=(8, 0))
    ftp_dl_btn = ttk.Button(buttons, text="Download", state="disabled")
    ftp_dl_btn.pack(side="left", padx=(8, 0))
    ftp_ul_btn = ttk.Button(buttons, text="Upload", state="disabled")
    ftp_ul_btn.pack(side="left", padx=(8, 0))

    def ftp_audit_anon():
        host = ftp_host_var.get().strip()
        try:
            port = int(ftp_port_var.get().strip())
        except ValueError:
            messagebox.showwarning("Check the input", "Port must be a number.")
            return
        if not host:
            return
        save_host(host)
        ftp_anon_btn.config(state="disabled")
        ftp_status.set(f"Auditing Anonymous FTP on {host}:{port}...")

        def task():
            try:
                ftp = ftplib.FTP()
                ftp.connect(host, port, timeout=8.0)
                welcome = ftp.getwelcome().splitlines()[0]
                ftp.login("anonymous", "audit@example.com")
                probe_dir = f"_audit_{uuid.uuid4().hex[:6]}"
                writable = False
                try:
                    ftp.mkd(probe_dir)
                    ftp.rmd(probe_dir)
                    writable = True
                except ftplib.all_errors:
                    pass
                ftp.quit()
                if writable:
                    msg = f"CRITICAL: Anonymous login + WRITE allowed! ({welcome})"
                else:
                    msg = f"WARN: Anonymous READ login allowed (Write blocked). ({welcome})"
                events.put(("ftp_anon_done", msg))
            except (*ftplib.all_errors, OSError) as err:
                events.put(("ftp_anon_done", f"PASS: Anonymous login denied ({err})"))

        threading.Thread(target=task, daemon=True).start()

    ftp_anon_btn = ttk.Button(buttons, text="Audit Anon", command=ftp_audit_anon)
    ftp_anon_btn.pack(side="left", padx=(8, 0))






    ftp_status = tk.StringVar(value="Disconnected.")
    ttk.Label(buttons, textvariable=ftp_status, style="Dim.TLabel").pack(side="left", padx=12)

    ftp_cwd_var = tk.StringVar(value="Path: /")
    ttk.Label(tab, textvariable=ftp_cwd_var, style="Dim.TLabel").pack(anchor="w", pady=(0, 4))
    frame, ftp_table = table(tab, ["Type", "Name", "Size"], [90, 520, 140])
    frame.pack(fill="both", expand=True)

    ftp_state = {"conn": None, "entries": []}

    def ftp_set_connected(connected):
            ftp_conn_btn.config(state="disabled" if connected else "normal")
            for b in (ftp_disc_btn, ftp_up_btn, ftp_dl_btn, ftp_ul_btn):
                b.config(state="normal" if connected else "disabled")
    
    def ftp_refresh():
        conn = ftp_state["conn"]
        if not conn:
            return
        ftp_status.set("Listing directory...")

        def task():
            try:
                cwd = conn.pwd()
                lines = []
                conn.retrlines("LIST", lines.append)
                entries = parse_ftp_list(lines)
                events.put(("ftp_list", (cwd, entries)))
            except ftplib.all_errors as err:
                events.put(("ftp_error", f"FTP error: {err}"))

        threading.Thread(target=task, daemon=True).start()

    def ftp_connect():
        host = ftp_host_var.get().strip()
        save_host(host)
        try:
            port = int(ftp_port_var.get().strip())
        except ValueError:
            messagebox.showwarning("Check the input", "Port must be a number.")
            return
        user = ftp_user_var.get().strip() or "anonymous"
        passwd = ftp_pass_var.get()
        use_tls = ftp_tls_var.get()
        ftp_conn_btn.config(state="disabled")
        ftp_status.set(f"Connecting to {host}:{port}{' (FTPS)' if use_tls else ''}...")

        def task():
            try:
                if use_tls:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    conn = ftplib.FTP_TLS(context=ctx)
                    conn.connect(host, port, timeout=8.0)
                    welcome = conn.getwelcome().splitlines()[0]
                    conn.login(user, passwd)
                    conn.prot_p()  # Encrypt data channel (file transfers & directory listings)
                else:
                    conn = ftplib.FTP()
                    conn.connect(host, port, timeout=8.0)
                    welcome = conn.getwelcome().splitlines()[0]
                    conn.login(user, passwd)
                ftp_state["conn"] = conn
                events.put(("ftp_connected", welcome))
            except (*ftplib.all_errors, OSError) as err:
                events.put(("ftp_error", f"Connection failed: {err}"))

        threading.Thread(target=task, daemon=True).start()

    def ftp_disconnect():
        conn = ftp_state["conn"]
        ftp_state["conn"] = None
        if conn:
            try:
                conn.quit()
            except (ftplib.all_errors, OSError):
                pass
        ftp_table.delete(*ftp_table.get_children())
        ftp_cwd_var.set("Path: /")
        ftp_status.set("Disconnected.")
        ftp_set_connected(False)

    def ftp_cd_up():
        conn = ftp_state["conn"]
        if not conn:
            return

        def task():
            try:
                conn.cwd("..")
                events.put(("ftp_refresh_req", None))
            except ftplib.all_errors as err:
                events.put(("ftp_error", f"Cannot move up: {err}"))

        threading.Thread(target=task, daemon=True).start()

    def ftp_on_double_click(_=None):
        selected = ftp_table.selection()
        conn = ftp_state["conn"]
        if not selected or not conn:
            return
        entry = ftp_state["entries"][int(selected[0])]
        if entry.kind != "dir":
            return

        def task():
            try:
                conn.cwd(entry.name)
                events.put(("ftp_refresh_req", None))
            except ftplib.all_errors as err:
                events.put(("ftp_error", f"Cannot open folder: {err}"))

        threading.Thread(target=task, daemon=True).start()

    def ftp_download():
        selected = ftp_table.selection()
        conn = ftp_state["conn"]
        if not selected or not conn:
            messagebox.showinfo("Download", "Select a file first.")
            return
        entry = ftp_state["entries"][int(selected[0])]
        if entry.kind == "dir":
            messagebox.showinfo("Download", "Select a file, not a directory.")
            return
        save_path = filedialog.asksaveasfilename(
            initialfile=entry.name,
            filetypes=[("All files", "*.*")]
)
        if not save_path:
            return
        ftp_status.set(f"Downloading {entry.name}...")

        def task():
            try:
                with open(save_path, "wb") as f:
                    conn.retrbinary(f"RETR {entry.name}", f.write)
                events.put(("ftp_msg", f"Downloaded: {entry.name}"))
            except (ftplib.all_errors, OSError) as err:
                events.put(("ftp_error", f"Download failed: {err}"))

        threading.Thread(target=task, daemon=True).start()

    def ftp_upload():
        conn = ftp_state["conn"]
        if not conn:
            return
        local_path = filedialog.askopenfilename()
        if not local_path:
            return
        remote_name = os.path.basename(local_path)
        ftp_status.set(f"Uploading {remote_name}...")

        def task():
            try:
                with open(local_path, "rb") as f:
                    conn.storbinary(f"STOR {remote_name}", f)
                events.put(("ftp_refresh_req", None))
            except (ftplib.all_errors, OSError) as err:
                events.put(("ftp_error", f"Upload failed: {err}"))

        threading.Thread(target=task, daemon=True).start()

    ftp_conn_btn.config(command=ftp_connect)
    ftp_disc_btn.config(command=ftp_disconnect)
    ftp_up_btn.config(command=ftp_cd_up)
    ftp_dl_btn.config(command=ftp_download)
    ftp_ul_btn.config(command=ftp_upload)
    ftp_table.bind("<Double-1>", ftp_on_double_click)

    def show_fix(_=None):
        selected = web_table.selection()
        fix_box.delete("1.0", "end")
        if selected:
            finding = web_result["findings"][int(selected[0])]
            fix_box.insert("end", f"{finding.check}\n{finding.detail}\n\n{finding.fix or 'Nothing to fix.'}")

    web_table.bind("<<TreeviewSelect>>", show_fix)

    def start_web_check():
        address=web_var.get()
        try:
            wc.parse_target(web_var.get())
            save_host(address)
        except ValueError as error:
            messagebox.showwarning("Check the input", str(error))
            return
        web_table.delete(*web_table.get_children())
        fix_box.delete("1.0", "end")
        web_score.set("")
        web_button.config(state="disabled")
        #address = web_var.get()

        def work():
            try:
                target, findings = wc.run_web_check(address, on_progress=lambda t: events.put(("web_progress", t)))
                events.put(("web_done", (target, findings)))
            except (ConnectionError, ValueError, OSError) as error:
                events.put(("web_error", str(error)))

        threading.Thread(target=work, daemon=True).start()

    web_button.config(command=start_web_check)

    def show_web_results(target, findings):
        order = {wc.FAIL: 0, wc.WARN: 1, wc.PASS: 2, wc.INFO: 3}
        findings = sorted(findings, key=lambda f: order[f.status])
        web_result.update(target=target, findings=findings)
        for i, f in enumerate(findings):
            web_table.insert("", "end", iid=str(i), tags=(f.status,),
                             values=(wc.SYMBOLS[f.status], f.category, f.check, f.detail))
        points = wc.score(findings)
        web_score.set(f"{points}/100")
        score_label.config(fg=green if points >= 80 else "#FBBF24" if points >= 50 else "#F87171")
        counts = {s: sum(f.status == s for f in findings) for s in order}
        web_status.set(f"{target.base}: {counts[wc.FAIL]} problem(s), {counts[wc.WARN]} warning(s), "
                       f"{counts[wc.PASS]} OK.")
        web_button.config(state="normal")

    #telnet 
    # Tab 6: Telnet / Raw TCP client
    # Tab 6: Telnet / Raw TCP client
    tab = ttk.Frame(tabs, padding=14)
    tabs.add(tab, text="Telnet / TCP")
    form = ttk.Frame(tab)
    form.pack(fill="x")
    tn_host_var = field(form, 0, "Host", "127.0.0.1", 28)
    ttk.Label(form, text="Port").grid(row=0, column=2, sticky="w", padx=(10, 4))
    tn_port_var = tk.StringVar(value="23")
    tn_port_entry = ttk.Entry(form, textvariable=tn_port_var, width=8)
    tn_port_entry.grid(row=0, column=3, sticky="w")

    tn_ssl_var = tk.BooleanVar(value=False)
    ttk.Checkbutton(form, text="SSL / TLS", variable=tn_ssl_var).grid(row=0, column=4, sticky="w", padx=(10, 0))

    def tn_auto_ssl(*_args):
        try:
            p = int(tn_port_var.get().strip())
            if p in (443, 465, 563, 636, 853, 989, 990, 992, 993, 995, 8443):
                tn_ssl_var.set(True)
        except ValueError:
            pass

    tn_port_var.trace_add("write", tn_auto_ssl)

    tn_conn_btn = ttk.Button(form, text="Connect", style="Go.TButton")
    tn_conn_btn.grid(row=0, column=5, padx=(12, 0))
    tn_disc_btn = ttk.Button(form, text="Disconnect", state="disabled")
    tn_disc_btn.grid(row=0, column=6, padx=(8, 0))
    tn_clear_btn = ttk.Button(form, text="Clear")
    tn_clear_btn.grid(row=0, column=7, padx=(8, 0))
    tn_status = tk.StringVar(value="Disconnected.")
    ttk.Label(form, textvariable=tn_status, style="Dim.TLabel").grid(row=0, column=8, padx=12, sticky="w")

    tn_output = tk.Text(
        tab, bg="#0d1117", fg="#c9d1d9", insertbackground="#c9d1d9",
        font=("Consolas", 10), relief="flat", wrap="word", state="disabled"
    )
    tn_output.pack(fill="both", expand=True, pady=(10, 8))

    cmd_bar = ttk.Frame(tab)
    cmd_bar.pack(fill="x")
    tn_cmd_var = tk.StringVar()
    tn_cmd_entry = ttk.Entry(cmd_bar, textvariable=tn_cmd_var)
    tn_cmd_entry.pack(side="left", fill="x", expand=True)
    tn_send_btn = ttk.Button(cmd_bar, text="Send", state="disabled")
    tn_send_btn.pack(side="left", padx=(8, 0))

    tn_state = {"sock": None}

    def tn_append(text):
        tn_output.config(state="normal")
        tn_output.insert("end", text)
        tn_output.see("end")
        tn_output.config(state="disabled")

    def tn_set_connected(connected):
        tn_conn_btn.config(state="disabled" if connected else "normal")
        tn_disc_btn.config(state="normal" if connected else "disabled")
        tn_send_btn.config(state="normal" if connected else "disabled")

    def tn_disconnect(reason="Disconnected."):
        sock = tn_state["sock"]
        tn_state["sock"] = None
        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        tn_status.set(reason)
        tn_set_connected(False)

    def tn_connect():
        host = tn_host_var.get().strip()
        save_host(host)
        try:
            port = int(tn_port_var.get().strip())
        except ValueError:
            messagebox.showwarning("Check the input", "Port must be a number.")
            return
        use_ssl = tn_ssl_var.get()
        tn_conn_btn.config(state="disabled")
        tn_disc_btn.config(state="normal")
        tn_status.set(f"Connecting to {host}:{port}{' (TLS)' if use_ssl else ''}...")

        def reader():
            sock = None
            try:
                raw_sock = socket.create_connection((host, port), timeout=3.5)
                if use_ssl:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    try:
                        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
                    except ValueError:
                        pass
                    sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                    tls_ver = sock.version() or "TLS"
                    conn_msg = f"Connected to {host}:{port} ({tls_ver})"
                else:
                    sock = raw_sock
                    conn_msg = f"Connected to {host}:{port}"

                sock.settimeout(None)
                tn_state["sock"] = sock
                events.put(("tn_connected", conn_msg))

                while True:
                    chunk = sock.recv(1024)
                    if not chunk:
                        if tn_state["sock"] is sock:
                            events.put(("tn_closed", "Connection closed by remote host."))
                        break
                    clean_bytes = negotiate_telnet(sock, chunk) if (port == 23 and not use_ssl) else chunk
                    text = decode_banner(clean_bytes)
                    if text:
                        events.put(("tn_data", text))
            except OSError as err:
                if sock is None or tn_state["sock"] is sock:
                    events.put(("tn_closed", f"Connection failed: {err}"))

        threading.Thread(target=reader, daemon=True).start()

    def tn_send(_=None):
        sock = tn_state["sock"]
        if not sock:
            return
        cmd = tn_cmd_var.get()
        tn_cmd_var.set("")
        tn_append(f"> {cmd}\n")
        try:
            sock.sendall((cmd + "\r\n").encode("utf-8"))
        except OSError as err:
            tn_disconnect(f"Send failed: {err}")

    tn_conn_btn.config(command=tn_connect)
    tn_disc_btn.config(command=lambda: tn_disconnect("Disconnected by user."))
    tn_clear_btn.config(command=lambda: (tn_output.config(state="normal"), tn_output.delete("1.0", "end"), tn_output.config(state="disabled")))
    tn_send_btn.config(command=tn_send)
    tn_cmd_entry.bind("<Return>", tn_send)

    # Tab 7: MSSQL Client
    tab = ttk.Frame(tabs, padding=14)
    tabs.add(tab, text="MSSQL Client")
    form = ttk.Frame(tab)
    form.pack(fill="x")
    sql_host_var = field(form, 0, "Host", "mireillemusic.com", 22)
    ttk.Label(form, text="Port").grid(row=0, column=2, sticky="w", padx=(10, 4))
    sql_port_var = tk.StringVar(value="1433")
    ttk.Entry(form, textvariable=sql_port_var, width=6).grid(row=0, column=3, sticky="w")
    ttk.Label(form, text="User").grid(row=0, column=4, sticky="w", padx=(10, 4))
    sql_user_var = tk.StringVar(value="sa")
    ttk.Entry(form, textvariable=sql_user_var, width=14).grid(row=0, column=5, sticky="w")
    ttk.Label(form, text="Password").grid(row=0, column=6, sticky="w", padx=(10, 4))
    sql_pass_var = tk.StringVar(value="")
    ttk.Entry(form, textvariable=sql_pass_var, show="*", width=14).grid(row=0, column=7, sticky="w")

    q_frame = ttk.Frame(tab)
    q_frame.pack(fill="x", pady=(10, 8))
    ttk.Label(q_frame, text="SQL Query").pack(side="left", padx=(0, 8))
    sql_query_var = tk.StringVar(value="SELECT name, database_id, create_date FROM sys.databases;")
    ttk.Entry(q_frame, textvariable=sql_query_var, width=68).pack(side="left", fill="x", expand=True, padx=(0, 8))

    sql_status = tk.StringVar(value="Ready.")

    def run_sql_query():
        if pymssql is None:
            messagebox.showerror("Missing library", "Please run: pip install pymssql")
            return
        host = sql_host_var.get().strip()
        save_host(host)
        port = sql_port_var.get().strip() or "1433"
        user = sql_user_var.get().strip()
        passwd = sql_pass_var.get()
        query = sql_query_var.get().strip()
        if not host or not user or not query:
            messagebox.showwarning("Check the input", "Host, User and SQL Query are required.")
            return
        sql_run_btn.config(state="disabled")
        sql_status.set(f"Connecting to {host}:{port}...")
        sql_out.delete("1.0", "end")

        def task():
            try:
                conn = pymssql.connect(
                    server=f"{host}:{port}",
                    user=user,
                    password=passwd,
                    login_timeout=6,
                    timeout=10,
                )
                cursor = conn.cursor()
                cursor.execute(query)
                if cursor.description:
                    cols = [desc[0] for desc in cursor.description]
                    rows = cursor.fetchall()
                    header = " | ".join(cols)
                    sep = "-" * max(len(header), 40)
                    lines = [header, sep] + [" | ".join(str(v) for v in row) for row in rows]
                    result_text = "\n".join(lines) if rows else f"{header}\n{sep}\n(0 rows)"
                    msg = f"Success ({len(rows)} rows)."
                else:
                    conn.commit()
                    result_text = f"Query executed successfully. Rows affected: {cursor.rowcount}"
                    msg = "Executed."
                conn.close()
                events.put(("sql_done", (result_text, msg)))
            except Exception as err:
                events.put(("sql_err", str(err)))

        threading.Thread(target=task, daemon=True).start()

    sql_run_btn = ttk.Button(q_frame, text="Run Query", style="Accent.TButton", command=run_sql_query)
    sql_run_btn.pack(side="left")

    def run_sql_audit():
        if pymssql is None:
            messagebox.showerror("Missing library", "Please run: pip install pymssql")
            return
        host = sql_host_var.get().strip()
        port = sql_port_var.get().strip() or "1433"
        user = sql_user_var.get().strip()
        passwd = sql_pass_var.get()
        if not host or not user:
            messagebox.showwarning("Check the input", "Host and User are required.")
            return
        save_host(host)
        sql_run_btn.config(state="disabled")
        sql_audit_btn.config(state="disabled")
        sql_status.set(f"Running security audit on {host}:{port}...")
        sql_out.delete("1.0", "end")

        audit_sql = """
        SELECT
            @@VERSION AS SqlVersion,
            SYSTEM_USER AS CurrentLogin,
            IS_SRVROLEMEMBER('sysadmin') AS IsSysAdmin,
            (SELECT CAST(value_in_use AS INT) FROM sys.configurations WHERE name = 'xp_cmdshell') AS XpCmdShell,
            (SELECT CAST(value_in_use AS INT) FROM sys.configurations WHERE name = 'Ad Hoc Distributed Queries') AS AdHocQueries,
            (SELECT is_disabled FROM sys.sql_logins WHERE name = 'sa') AS SaDisabled;
        """

        def task():
            try:
                conn = pymssql.connect(
                    server=f"{host}:{port}",
                    user=user,
                    password=passwd,
                    login_timeout=6,
                    timeout=10,
                )
                cursor = conn.cursor()
                cursor.execute(audit_sql)
                row = cursor.fetchone()
                conn.close()

                ver, login_name, is_admin, xp_cmd, adhoc, sa_dis = row
                report = [
                    "=== MSSQL SECURITY AUDIT REPORT ===",
                    f"Connected Login : {login_name}",
                    f"[{'FAIL' if is_admin == 1 else 'PASS'}] sysadmin Role        : {'YES (High privilege account!)' if is_admin == 1 else 'No'}",
                    f"[{'FAIL' if xp_cmd == 1 else 'PASS'}] xp_cmdshell          : {'ENABLED (Critical OS command risk!)' if xp_cmd == 1 else 'Disabled'}",
                    f"[{'WARN' if adhoc == 1 else 'PASS'}] Ad Hoc Dist. Queries : {'Enabled' if adhoc == 1 else 'Disabled'}",
                    f"[{'WARN' if sa_dis == 0 else 'PASS'}] 'sa' Account Status  : {'ACTIVE (Recommend disabling/renaming)' if sa_dis == 0 else 'Disabled'}",
                    "",
                    "--- Server Version ---",
                    ver.strip()
                ]
                events.put(("sql_done", ("\n".join(report), "Security audit completed.")))
            except Exception as err:
                events.put(("sql_err", str(err)))

        threading.Thread(target=task, daemon=True).start()

    sql_audit_btn = ttk.Button(q_frame, text="Security Audit", command=run_sql_audit)
    sql_audit_btn.pack(side="left", padx=(6, 0))

    ttk.Label(tab, textvariable=sql_status).pack(anchor="w", pady=(0, 6))

    sql_out = tk.Text(tab, height=18, bg="#0b1220", fg="#e2e8f0", insertbackground="#e2e8f0", font=("Consolas", 10))
    sql_out.pack(fill="both", expand=True)


    # Tab 8: SMB Shares
    tab = ttk.Frame(tabs, padding=14)
    tabs.add(tab, text="SMB Shares")
    smb_form = ttk.Frame(tab)
    smb_form.pack(fill="x")
    smb_host_var = field(smb_form, 0, "Host", "192.168.10.1", 22)
    ttk.Label(smb_form, text="Port").grid(row=0, column=2, sticky="w", padx=(10, 4))
    smb_port_var = tk.StringVar(value="445")
    ttk.Entry(smb_form, textvariable=smb_port_var, width=6).grid(row=0, column=3, sticky="w")
    ttk.Label(smb_form, text="User (empty=Guest)").grid(row=0, column=4, sticky="w", padx=(10, 4))
    smb_user_var = tk.StringVar(value="")
    ttk.Entry(smb_form, textvariable=smb_user_var, width=16).grid(row=0, column=5, sticky="w")
    ttk.Label(smb_form, text="Password").grid(row=0, column=6, sticky="w", padx=(10, 4))
    smb_pass_var = tk.StringVar(value="")
    ttk.Entry(smb_form, textvariable=smb_pass_var, show="*", width=16).grid(row=0, column=7, sticky="w")

    smb_btn_row = ttk.Frame(tab)
    smb_btn_row.pack(fill="x", pady=(10, 8))
    smb_status = tk.StringVar(value="Ready. Leave User/Password empty to test Anonymous / Null Session.")

    def list_smb_shares():
        if smbclient is None:
            messagebox.showerror("Missing library", "Please run: pip install smbprotocol")
            return
        host = smb_host_var.get().strip()
        save_host(host)
        port = int(smb_port_var.get().strip() or "445")
        user = smb_user_var.get().strip()
        passwd = smb_pass_var.get()
        if not host:
            messagebox.showwarning("Check the input", "Host is required.")
            return
        smb_list_btn.config(state="disabled")
        smb_status.set(f"Enumerating SMB shares on {host}:{port}...")
        smb_table.delete(*smb_table.get_children())

        def task():
            try:
                conn = Connection(uuid.uuid4(), host, port)
                conn.connect(timeout=15.0)
                session = Session(conn, username=user, password=passwd)
                session.connect()
                # Query administrative SRVSVC pipe for share enumeration
                from smbprotocol.open import Open, CreateDisposition, FilePipePrinterAccessMask, ShareAccess
                from smbprotocol.tree import TreeConnect
                tree = TreeConnect(session, rf"\\{host}\IPC$")
                tree.connect()
                pipe = Open(tree, "srvsvc")
                pipe.create(
                    impersonation_level=2,
                    desired_access=FilePipePrinterAccessMask.FILE_READ_DATA | FilePipePrinterAccessMask.FILE_WRITE_DATA,
                    file_attributes=0,
                    share_access=ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE,
                    create_disposition=CreateDisposition.FILE_OPEN,
                    create_options=0,
                )
                # DCE/RPC Bind (SRVSVC UUID: 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3.0)
                rpc_bind = (
                    b"\x05\x00\x0b\x03\x10\x00\x00\x00\x48\x00\x00\x00\x01\x00\x00\x00"
                    b"\xb8\x10\xb8\x10\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00"
                    b"\xc8\x4f\x32\x4b\x70\x16\xd3\x01\x12\x78\x5a\x47\xbf\x6e\xe1\x88"
                    b"\x03\x00\x00\x00\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00"
                    b"\x2b\x10\x48\x60\x02\x00\x00\x00"
                )
                pipe.write(rpc_bind, 0)
                pipe.read(0, 1024)

                # NetrShareEnum (Opnum 15, Level 1)
                server_unc = f"\\\\{host}\x00".encode("utf-16le")
                max_len = len(server_unc) // 2
                pad = b"\x00" * ((4 - (len(server_unc) % 4)) % 4)
                stub = (
                    b"\x00\x00\x02\x00"
                    + struct.pack("<III", max_len, 0, max_len)
                    + server_unc + pad
                    + struct.pack("<IIIIII", 1, 1, 0x00020004, 0, 0, 0xFFFFFFFF)
                    + b"\x00\x00\x00\x00"
                )
                pkt_len = 24 + len(stub)
                rpc_req = (
                    b"\x05\x00\x00\x03\x10\x00\x00\x00"
                    + struct.pack("<HH", pkt_len, 0)
                    + b"\x02\x00\x00\x00"
                    + struct.pack("<I", len(stub))
                    + b"\x00\x00\x0f\x00"
                    + stub
                )
                pipe.write(rpc_req, 0)
                raw = pipe.read(0, 8192)
                pipe.close()
                tree.disconnect()
                session.disconnect()
                conn.disconnect()

                # Extract readable UTF-16LE share names from RPC response
                shares = []
                text_blob = raw[48:].decode("utf-16le", errors="ignore")
                for token in text_blob.split("\x00"):
                    clean = "".join(ch for ch in token if ch.isprintable()).strip()
                    if len(clean) >= 2 and not clean.startswith("\\"):
                        if clean not in shares:
                            shares.append(clean)
                events.put(("smb_done", shares))
            except Exception as err:
                events.put(("smb_err", str(err)))

        threading.Thread(target=task, daemon=True).start()

    smb_list_btn = ttk.Button(smb_btn_row, text="List Shares", style="Accent.TButton", command=list_smb_shares)
    smb_list_btn.pack(side="left")
    ttk.Label(smb_btn_row, textvariable=smb_status).pack(side="left", padx=(12, 0))

    smb_table = ttk.Treeview(tab, columns=("share", "note"), show="headings", height=16)
    smb_table.heading("share", text="Share / Comment")
    smb_table.heading("note", text="Security Assessment")
    smb_table.column("share", width=340)
    smb_table.column("note", width=460)
    smb_table.pack(fill="both", expand=True)
    

    # Events from the worker threads
    
    def poll():
        try:
            while True:
                kind, data = events.get_nowait()
                if kind == "open":
                    scan_results.append(data)
                    scan_table.insert("", "end", values=(data.host, data.port, data.service, data.banner))
                elif kind == "scan_progress":
                    scan_bar.config(maximum=data[1], value=data[0])
                elif kind == "scan_done":
                    found, seconds = data
                    scan_table.delete(*scan_table.get_children())
                    for item in found:
                        scan_table.insert("", "end", values=(item.host, item.port, item.service, item.banner))
                    stopped = " (stopped)" if jobs["stop"].is_set() else ""
                    scan_status.set(f"{len(found)} open port(s) found in {seconds:.1f} s{stopped}.")
                elif kind == "live":
                    sweep_results.append(data)
                    sweep_table.insert("", "end", values=(data.host, "" if data.ms is None else f"{data.ms:g}", data.name))
                elif kind == "sweep_progress":
                    sweep_bar.config(maximum=data[1], value=data[0])
                elif kind == "sweep_done":
                    sweep_table.delete(*sweep_table.get_children())
                    for item in data:
                        sweep_table.insert("", "end", values=(item.host, "" if item.ms is None else f"{item.ms:g}", item.name))
                    stopped = " (stopped)" if jobs["stop"].is_set() else ""
                    sweep_status.set(f"{len(data)} host(s) answered{stopped}.")
                elif kind == "web_progress":
                    web_status.set(data)
                elif kind == "web_done":
                    show_web_results(*data)
                elif kind == "web_error":
                    web_status.set(data)
                    web_button.config(state="normal")
                elif kind == "log":
                    write(data)
                elif kind == "error":
                    messagebox.showerror("Error", data)
                elif kind == "finished":
                    start_buttons, stop_button = data
                    for b in start_buttons:
                        b.config(state="normal")
                    stop_button.config(state="disabled")
                    jobs["busy"] = False
                elif kind == "ftp_connected":
                    ftp_set_connected(True)
                    ftp_status.set(data)
                    ftp_refresh()
                elif kind == "ftp_refresh_req":
                    ftp_refresh()
                elif kind == "ftp_list":
                    cwd, entries = data
                    ftp_state["entries"] = entries
                    ftp_cwd_var.set(f"Path: {cwd}")
                    ftp_table.delete(*ftp_table.get_children())
                    for i, e in enumerate(entries):
                        ftp_table.insert("", "end", iid=str(i), values=(e.kind.upper(), e.name, e.size))
                    ftp_status.set(f"Connected ({len(entries)} item(s)).")
                elif kind == "ftp_msg":
                    ftp_status.set(data)
                elif kind == "ftp_error":
                    ftp_status.set(data)
                    if not ftp_state["conn"]:
                        ftp_set_connected(False)
                elif kind == "tn_connected":
                    tn_set_connected(True)
                    tn_status.set(data)
                    tn_append(f"--- {data} ---\n")
                elif kind == "tn_data":
                    tn_append(data)
                elif kind == "tn_closed":
                    tn_disconnect(data)
                    tn_append(f"\n--- {data} ---\n")

                elif kind == "sql_done":
                    text, msg = data
                    sql_out.insert("1.0", text)
                    sql_status.set(msg)
                    sql_run_btn.config(state="normal")
                    sql_audit_btn.config(state="normal")


                elif kind == "sql_err":
                    sql_out.insert("1.0", f"Error:\n{data}")
                    sql_status.set("Query failed.")
                    sql_run_btn.config(state="normal")
                    sql_audit_btn.config(state="normal")

                elif kind == "smb_done":
                    for item in data:
                        risk = "Admin hidden share" if item.endswith("$") else "Exposed network share"
                        smb_table.insert("", "end", values=(item, risk))
                    smb_status.set(f"Done ({len(data)} entry/entries retrieved).")
                    smb_list_btn.config(state="normal")
                elif kind == "smb_err":
                    smb_status.set(f"Failed: {data}")
                    smb_list_btn.config(state="normal")

                elif kind == "ftp_anon_done":
                    ftp_status.set(data)
                    ftp_anon_btn.config(state="normal")
        except queue.Empty:
            pass
        root.after(50, poll)

    # Menu
    def export(rows, headers, what):
        if not rows:
            messagebox.showinfo("Nothing to export", f"Run a {what} first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if path:
            save_csv(path, rows, headers)

    def save_web_report():
        if not web_result["findings"]:
            messagebox.showinfo("Nothing to save", "Run a web check first.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text", "*.txt")],
                                            initialfile=f"web-check-{web_result['target'].host}.txt")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(wc.format_report(web_result["target"], web_result["findings"]))

    def toggle_test_server():
        if test_server["server"]:
            test_server["server"].close()
            test_server["server"] = None
            server_menu.entryconfig(0, label="Start test server")
            messagebox.showinfo("Test server", "Test server stopped.")
            return
        server = TestServer()
        test_server["server"] = server
        server_menu.entryconfig(0, label=f"Stop test server (port {server.port})")
        targets_var.set("127.0.0.1")
        ports_var.set(f"{PRESETS['Well-known (20)']},{server.port}")
        tabs.select(0)
        messagebox.showinfo("Test server", f"Listening on 127.0.0.1:{server.port}.\n\n"
                            "Its port was added to the scan. Start the scan to see it show up as open.")

    def about():
        messagebox.showinfo("About", "Network Toolkit\n\nPort scanner, live host finder, ping, DNS lookup and web check.\n\n"
                            "Only scan networks you own or have permission to scan.\n\n"
                            "Developed by: Devrim Savas Yilmaz")

    menu = tk.Menu(root)
    file_menu = tk.Menu(menu, tearoff=0)
    file_menu.add_command(label="Export open ports...", command=lambda: export(
        [(r.host, r.port, r.service) for r in sorted(scan_results, key=lambda r: (sort_key(r.host), r.port))],
        ["host", "port", "service"], "port scan"))
    file_menu.add_command(label="Export live hosts...", command=lambda: export(
        [(r.host, r.ms, r.name) for r in sorted(sweep_results, key=lambda r: sort_key(r.host))],
        ["host", "ping_ms", "name"], "live host search"))
    file_menu.add_command(label="Save web check report...", command=save_web_report)
    file_menu.add_separator()
    file_menu.add_command(label="Exit", command=root.destroy)
    menu.add_cascade(label="File", menu=file_menu)
    server_menu = tk.Menu(menu, tearoff=0)
    server_menu.add_command(label="Start test server", command=toggle_test_server)
    menu.add_cascade(label="Tools", menu=server_menu)
    help_menu = tk.Menu(menu, tearoff=0)
    help_menu.add_command(label="About", command=about)
    menu.add_cascade(label="Help", menu=help_menu)
    root.config(menu=menu)

    root.after(50, poll)
    root.mainloop()


if __name__ == "__main__":
    run_gui()
