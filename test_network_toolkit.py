"""Tests for the network code. They only use this computer (127.0.0.1)."""
import socket
import threading

import network_toolkit as nt


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def raises(func, *args):
    try:
        func(*args)
    except ValueError:
        return True
    return False


def test_targets_cidr_range_and_names():
    assert len(nt.parse_targets("192.168.1.0/24")) == 254
    assert nt.parse_targets("10.0.0.5-7") == ["10.0.0.5", "10.0.0.6", "10.0.0.7"]
    assert nt.parse_targets("10.0.0.254-10.0.1.1") == ["10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"]
    assert nt.parse_targets("10.0.0.1, example.com 10.0.0.1") == ["10.0.0.1", "example.com"]
    assert nt.parse_targets("10.0.0.9/32") == ["10.0.0.9"]


def test_targets_reject_bad_input():
    assert raises(nt.parse_targets, "")
    assert raises(nt.parse_targets, "10.0.0.0/8")
    assert raises(nt.parse_targets, "10.0.0.9-3")
    assert raises(nt.parse_targets, "10.0.0.300")


def test_ports_lists_ranges_and_limits():
    assert nt.parse_ports("443, 22,80-82,22") == [22, 80, 81, 82, 443]
    assert len(nt.parse_ports(nt.PRESETS["Ports 1-1024"])) == 1024
    for bad in ["", "0", "70000", "90-80", "abc"]:
        assert raises(nt.parse_ports, bad), bad


def test_every_preset_is_valid():
    for text in nt.PRESETS.values():
        assert nt.parse_ports(text)


def test_service_names():
    assert nt.service_name(22) == "ssh" and nt.service_name(3389) == "rdp"
    assert isinstance(nt.service_name(54321), str)


def test_check_port_open_and_closed():
    server = nt.TestServer()
    try:
        assert nt.check_port("127.0.0.1", server.port) is not None
        assert nt.check_port("127.0.0.1", free_port()) is None
    finally:
        server.close()


def test_scan_finds_only_the_open_port_and_reports_progress():
    server = nt.TestServer()
    seen, progress = [], []
    try:
        ports = [free_port(), server.port, free_port()]
        found = nt.scan(["127.0.0.1"], ports, timeout=0.3, on_open=seen.append,
                        on_progress=lambda d, t: progress.append((d, t)))
    finally:
        server.close()
    assert found == [nt.OpenPort("127.0.0.1", server.port, nt.service_name(server.port))]
    assert seen == found
    assert progress[-1] == (3, 3)


def test_scan_is_parallel():
    import time
    start = time.perf_counter()
    nt.scan(["127.0.0.1"], list(range(40000, 40400)), timeout=0.5)
    assert time.perf_counter() - start < 10     # 400 ports one by one could take minutes


def test_scan_can_be_stopped():
    stop = threading.Event()
    stop.set()
    progress = []
    nt.scan(["127.0.0.1"], list(range(41000, 42000)), timeout=0.2, stop=stop,
            on_progress=lambda d, t: progress.append(d))
    assert len(progress) < 1000


def test_scan_refuses_huge_jobs():
    assert raises(nt.scan, ["127.0.0.1"] * 101, list(range(1, 2001)))   # 202,000 checks


def test_ping_command_per_system():
    assert nt.ping_command("1.2.3.4", 1.0, "Windows") == ["ping", "-n", "1", "-w", "1000", "1.2.3.4"]
    assert nt.ping_command("1.2.3.4", 1.0, "Linux") == ["ping", "-c", "1", "-W", "1", "1.2.3.4"]


def test_parse_ping_output_windows_linux_and_failures():
    windows = "Reply from 192.168.1.1: bytes=32 time=3ms TTL=64"
    windows_fast = "Reply from 127.0.0.1: bytes=32 time<1ms TTL=128"
    norwegian = "Svar fra 192.168.1.1: byte=32 tid=12ms TTL=64"
    linux = "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=14.2 ms"
    unreachable = "Reply from 192.168.1.5: Destination host unreachable."
    timeout = "Request timed out."
    assert nt.parse_ping_output(windows) == (True, 3.0)
    assert nt.parse_ping_output(windows_fast) == (True, 1.0)
    assert nt.parse_ping_output(norwegian) == (True, 12.0)
    assert nt.parse_ping_output(linux) == (True, 14.2)
    assert nt.parse_ping_output(unreachable) == (False, None)
    assert nt.parse_ping_output(timeout) == (False, None)


def test_ping_sends_an_ipv4_address_for_a_name():
    import subprocess
    sent = []
    real_run = nt.subprocess.run
    nt.subprocess.run = lambda cmd, **kw: (sent.append(cmd), subprocess.CompletedProcess(
        cmd, 0, stdout="Reply from 127.0.0.1: bytes=32 time<1ms TTL=128"))[1]
    try:
        assert nt.ping("localhost") == (True, 1.0)
    finally:
        nt.subprocess.run = real_run
    assert sent[0][-1] == "127.0.0.1"


def test_resolve_localhost_and_local_network():
    assert "127.0.0.1" in nt.resolve("localhost")
    assert nt.local_network("192.168.1.37") == "192.168.1.0/24"


def test_test_server_counts_connections():
    server = nt.TestServer()
    try:
        nt.check_port("127.0.0.1", server.port)
        import time
        time.sleep(0.2)
        assert server.connections >= 1
    finally:
        server.close()


def test_save_csv():
    import os
    import tempfile
    path = os.path.join(tempfile.mkdtemp(), "out.csv")
    nt.save_csv(path, [("127.0.0.1", 22, "ssh")], ["host", "port", "service"])
    with open(path, encoding="utf-8") as f:
        assert f.read().splitlines() == ["host,port,service", "127.0.0.1,22,ssh"]


if __name__ == "__main__":
    tests = [f for name, f in sorted(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
    print(f"All {len(tests)} tests passed")