"""Network Toolkit: port scanner, live host finder, ping, DNS lookup and web check.

The network code at the top has no GUI code, so it can be tested on its own.
The Tkinter app at the bottom is only a window on top of it.
Only scan networks you own or have permission to scan.
"""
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

import web_check as wc

MAX_HOSTS = 4096            # A /20; stops a typo like /8 from scanning 16 million addresses
MAX_PORTS = 10_000
MAX_JOBS = 200_000          # hosts x ports
DEFAULT_TIMEOUT = 0.5

PRESETS = {
    "Well-known (20)": "21,22,23,25,53,80,110,135,139,143,443,445,993,995,1433,3306,3389,5432,5900,8080",
    "Web": "80,443,8000,8008,8080,8443",
    "Remote access": "22,23,3389,5900,5985",
    "Databases": "1433,1521,3306,5432,6379,27017",
    "Files and printers": "21,139,445,515,631,9100",
    "Ports 1-1024": "1-1024",
}

# getservbyport differs between systems, so the common ones are fixed here
SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb", 515: "printer",
    631: "ipp", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 3306: "mysql",
    3389: "rdp", 5432: "postgresql", 5900: "vnc", 5985: "winrm", 6379: "redis",
    8000: "http-alt", 8008: "http-alt", 8080: "http-proxy", 8443: "https-alt", 9100: "jetdirect",
    27017: "mongodb",
}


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


# --- Parsing user input (no GUI code) ---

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


# --- Network (no GUI code) ---

def check_port(host, port, timeout=DEFAULT_TIMEOUT):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            return sock.connect_ex((host, port)) == 0
        except OSError:                 # Unknown host name, network down, ...
            return False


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
            if future.result():
                host, port = futures[future]
                item = OpenPort(host, port, service_name(port))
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

    def field(parent, row, label, value, width=40):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=4, padx=(0, 10))
        var = tk.StringVar(value=value)
        ttk.Entry(parent, textvariable=var, width=width).grid(row=row, column=1, sticky="w", pady=4)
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
    frame, scan_table = table(tab, ["Host", "Port", "Service"], [300, 120, 300])
    frame.pack(fill="both", expand=True)
    scan_results = []

    def start_scan():
        try:
            hosts = parse_targets(targets_var.get())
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

    def start_sweep():
        try:
            hosts = parse_targets(sweep_var.get())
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

        def task():
            alive, ms = ping(host)
            if not alive:
                return f"> ping {host}\n  no reply"
            return f"> ping {host}\n  reply" + (f" in {ms:g} ms" if ms is not None else "")

        background(task)

    def do_resolve():
        name = lookup_var.get().strip()

        def task():
            try:
                return f"> resolve {name}\n" + "\n".join(f"  {ip}" for ip in resolve(name))
            except OSError:
                return f"> resolve {name}\n  could not resolve"

        background(task)

    def do_reverse():
        ip = lookup_var.get().strip()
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

    def show_fix(_=None):
        selected = web_table.selection()
        fix_box.delete("1.0", "end")
        if selected:
            finding = web_result["findings"][int(selected[0])]
            fix_box.insert("end", f"{finding.check}\n{finding.detail}\n\n{finding.fix or 'Nothing to fix.'}")

    web_table.bind("<<TreeviewSelect>>", show_fix)

    def start_web_check():
        try:
            wc.parse_target(web_var.get())
        except ValueError as error:
            messagebox.showwarning("Check the input", str(error))
            return
        web_table.delete(*web_table.get_children())
        fix_box.delete("1.0", "end")
        web_score.set("")
        web_button.config(state="disabled")
        address = web_var.get()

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

    # Events from the worker threads
    def poll():
        try:
            while True:
                kind, data = events.get_nowait()
                if kind == "open":
                    scan_results.append(data)
                    scan_table.insert("", "end", values=(data.host, data.port, data.service))
                elif kind == "scan_progress":
                    scan_bar.config(maximum=data[1], value=data[0])
                elif kind == "scan_done":
                    found, seconds = data
                    scan_table.delete(*scan_table.get_children())
                    for item in found:
                        scan_table.insert("", "end", values=(item.host, item.port, item.service))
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
