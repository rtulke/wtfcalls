"""Unit tests for the non-UI modules"""
import json

import pytest

from wtfcalls.collector import parse_lsof_output
from wtfcalls.connection import Connection, normalize_ip
from wtfcalls.dns_resolver import DNSResolver
from wtfcalls.chart import nice_ceiling, render_chart, summarize
from wtfcalls.filters import ConnectionFilter, FilterError, matches_search, parse_int_ranges
from helpers import FakeCollector, FakeTraffic, make_conn
from wtfcalls.history import RateSeries, TrafficHistory
from wtfcalls.pacing import AutoInterval
from wtfcalls.security import SecurityConfigError, SecurityMonitor, ThreatIntelligence, compile_condition
from wtfcalls.tracker import ConnectionTracker
from wtfcalls.traffic import TrafficMonitor, parse_nettop_output, parse_ss_output
from wtfcalls.utils import ExportError, export_alerts, export_connections


# ---------------------------------------------------------------- connection

@pytest.mark.parametrize("raw,expected", [
    ("[::1]", "::1"),
    ("fe80::1%eth0", "fe80::1"),
    ("::ffff:1.2.3.4", "1.2.3.4"),
    ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
    ("10.0.0.1", "10.0.0.1"),
    ("*", "*"),
    ("", ""),
])
def test_normalize_ip(raw, expected):
    assert normalize_ip(raw) == expected


def test_direction_explicit_beats_heuristic():
    assert Connection(1, "a", 22, "b", 50000, "sshd").direction == "in"
    assert Connection(1, "a", 22, "b", 50000, "sshd", direction="out").direction == "out"
    assert Connection(1, "a", 50000, "b", 443, "curl").direction == "out"


# ----------------------------------------------------------------- collector

LSOF = """COMMAND     PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
Google\\x20Chrome 1220 me 25u IPv4 0x1 0t0 TCP 192.168.1.156:61974->40.114.178.124:443 (ESTABLISHED)
Google\\x20Chrome 1220 me 26u IPv6 0x2 0t0 TCP [2a02::1]:61726->[2a00:1450::2003]:443 (ESTABLISHED)
sshd        400 root 3u IPv4 0x3 0t0 TCP *:22 (LISTEN)
sshd        401 root 4u IPv4 0x4 0t0 TCP 192.168.1.156:22->192.168.1.50:51000 (ESTABLISHED)
mDNSRespo   300 me 6u IPv4 0x5 0t0 UDP *:5353
garbage line
"""


def test_parse_lsof_output():
    conns, listeners = parse_lsof_output(LSOF)
    assert listeners == [
        {'pid': 400, 'name': 'sshd', 'proto': 'tcp', 'ip': '*', 'port': 22},
        {'pid': 300, 'name': 'mDNSRespo', 'proto': 'udp', 'ip': '*', 'port': 5353},
    ]
    assert [(c['name'], c['lip'], c['lp'], c['rip'], c['rp']) for c in conns] == [
        ("Google Chrome", "192.168.1.156", 61974, "40.114.178.124", 443),
        ("Google Chrome", "2a02::1", 61726, "2a00:1450::2003", 443),
        ("sshd", "192.168.1.156", 22, "192.168.1.50", 51000),
    ]


# ------------------------------------------------------------------- traffic

SS = """ESTAB 0 0 192.168.1.135:39520 34.128.128.0:443
\t cubic wscale:8,7 rto:208 bytes_sent:2315 bytes_acked:2316 bytes_received:1920 segs_out:7
ESTAB 0 0 [2a02::1]:34654 [2607:6bc0::10]:443
\t cubic bytes_acked:100 bytes_received:200
ESTAB 0 0 [::ffff:10.0.0.1]:8080 [::ffff:10.0.0.2]:40000
\t cubic bytes_sent:5 bytes_received:6
ESTAB 0 0 10.0.0.1:1 10.0.0.2:2
\t cubic wscale:8,7
SYN-SENT 0 1 10.0.0.1:3 10.0.0.2:4 cubic bytes_acked:7 bytes_received:8
"""


def test_parse_ss_output():
    assert parse_ss_output(SS) == {
        ("192.168.1.135", 39520, "34.128.128.0", 443): (2316, 1920),
        ("2a02::1", 34654, "2607:6bc0::10", 443): (100, 200),
        ("10.0.0.1", 8080, "10.0.0.2", 40000): (5, 6),
        ("10.0.0.1", 3, "10.0.0.2", 4): (7, 8),   # one-line (-O) format
    }
    assert parse_ss_output("") == {}


def test_parse_nettop_output():
    out = (",bytes_in,bytes_out,\n"
           "apsd.85,5000,6000,\n"
           "tcp4 192.168.1.10:49152<->17.57.144.10:5223,1234,567,\n"
           "tcp6 fe80::1%en0.52344<->2a00::5.443,10,20,\n"
           "udp4 *:5353<->*:*,1,2,\n"
           "tcp4 *:22<->*:*,,,\n"
           "tcp6 *.22<->*.*,,,\n"
           "quic4 192.168.64.5:59818<->17.248.192.28:443,9465,6644,\n")
    assert parse_nettop_output(out) == {
        ("192.168.1.10", 49152, "17.57.144.10", 5223): (567, 1234),
        ("fe80::1", 52344, "2a00::5", 443): (20, 10),
        ("192.168.64.5", 59818, "17.248.192.28", 443): (6644, 9465),
    }


def test_traffic_monitor_never_invents_numbers(monkeypatch):
    monitor = TrafficMonitor()
    monitor.available = True
    conn = make_conn()
    key4 = (conn.lip, conn.lp, conn.rip, conn.rp)

    monkeypatch.setattr(monitor, "_collect", lambda: {})
    monitor.update({conn.key: conn})
    assert (conn.traffic_measured, conn.bytes_sent, conn.bytes_received) == (False, 0, 0)

    monkeypatch.setattr(monitor, "_collect", lambda: {key4: (10, 20)})
    monitor.update({conn.key: conn})
    assert (conn.traffic_measured, conn.bytes_sent, conn.bytes_received) == (True, 10, 20)

    # A fresh object for the same socket keeps the last real value if a poll misses it
    again = make_conn()
    monkeypatch.setattr(monitor, "_collect", lambda: {})
    monitor.update({again.key: again})
    assert (again.traffic_measured, again.bytes_sent) == (True, 10)

    monitor.update({})
    assert monitor.traffic_history == {} and monitor._last == {}


def test_traffic_monitor_disables_itself_when_tool_is_missing(monkeypatch):
    import subprocess
    monitor = TrafficMonitor()
    monitor.available = True
    monitor.platform = 'Linux'

    def boom(*a, **k):
        raise FileNotFoundError("ss")
    monkeypatch.setattr(subprocess, "run", boom)
    for _ in range(3):
        monitor.update({})
    assert monitor.available is False


# ------------------------------------------------------------------ security

def test_compile_condition_whitelist():
    cond = compile_condition("(conn.process_name in ['bash', 'sh']) and conn.rp % 1000 == 22")
    assert cond(make_conn(name="sh", rp=2022)) is True
    assert cond(make_conn(name="curl", rp=2022)) is False
    assert compile_condition("conn.process_name.lower().startswith('py')")(make_conn(name="Python")) is True
    for bad in ("__import__('os').system('id')", "conn.__class__", "open('/etc/passwd')",
                "[c for c in conn.rip]", "(lambda: 1)()", "conn.rp.bit_length()", "", "1 +"):
        with pytest.raises(ValueError):
            compile_condition(bad)


def test_security_flags_are_stable_on_every_check():
    """The verdict must not depend on when or how often a connection is analyzed"""
    monitor = SecurityMonitor(quiet=True)
    for _ in range(3):
        conn = make_conn(name="nc", rp=4444)      # fresh object each poll, like the collector
        alerts_before = len(monitor.alert_history)
        monitor.check_connections({conn.key: conn})
        assert conn.suspicious and conn.threat_level == 1
        assert "Suspicious port" in conn.notes
    assert len(monitor.alert_history) == 1         # but only one alert


def test_malicious_ip_keeps_level_two(tmp_path):
    cfg = tmp_path / "sec.json"
    cfg.write_text(json.dumps({"malicious_ips": ["203.0.113.45", "not-an-ip"]}))
    monitor = SecurityMonitor(str(cfg), quiet=True)
    for _ in range(2):
        conn = make_conn(name="firefox", rip="203.0.113.45")
        monitor.check_connections({conn.key: conn})
        assert conn.threat_level == 2
    assert monitor.alert_history[0]['level'] == 'critical'


def test_ssh_is_not_a_shell():
    intel = ThreatIntelligence()
    assert not intel._is_unusual_subprocess_connection(make_conn(name="ssh"))
    assert not intel._is_unusual_subprocess_connection(make_conn(name="dbus-launch"))
    assert intel._is_unusual_subprocess_connection(make_conn(name="bash"))
    assert not intel._is_unusual_subprocess_connection(make_conn(name="python3.13"))


def test_trusted_process_and_custom_rules(tmp_path):
    cfg = tmp_path / "sec.yaml"
    cfg.write_text(
        "trusted_processes: [nc]\n"
        "custom_rules:\n"
        "  - {name: High, condition: 'conn.rp > 50000', threat_level: 1, exceptions: [torrent]}\n"
        "  - {name: Evil, condition: '__import__(\"os\")', threat_level: 2}\n"
        "  - {name: Broken}\n")
    intel = ThreatIntelligence(str(cfg))
    assert [r['name'] for r in intel.rules][-1] == "High"   # Evil and Broken were rejected

    trusted = make_conn(name="nc", rp=4444)
    intel.analyze_connection(trusted)
    assert not trusted.suspicious and trusted.notes == "Trusted process"

    high = make_conn(name="firefox", rp=60000)
    intel.analyze_connection(high)
    assert high.suspicious and "High" in high.notes

    excepted = make_conn(name="qbittorrent", rp=60000)
    intel.analyze_connection(excepted)
    assert "High" not in excepted.notes


def test_bad_security_config_is_an_error(tmp_path):
    with pytest.raises(SecurityConfigError):
        ThreatIntelligence(str(tmp_path / "missing.yaml"))
    bad = tmp_path / "bad.json"
    bad.write_text("{nope")
    with pytest.raises(SecurityConfigError):
        ThreatIntelligence(str(bad))
    other = tmp_path / "rules.txt"
    other.write_text("x")
    with pytest.raises(SecurityConfigError):
        ThreatIntelligence(str(other))
    lst = tmp_path / "list.json"
    lst.write_text("[1, 2]")
    with pytest.raises(SecurityConfigError):
        ThreatIntelligence(str(lst))


def test_shipped_default_config_loads():
    import os
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "default_security.yaml")
    intel = ThreatIntelligence(path)
    names = [r['name'] for r in intel.rules]
    assert "High-port scanning" in names and "Non-standard shell port connection" in names


# ------------------------------------------------------------------- filters

def test_parse_int_ranges():
    assert parse_int_ranges("80, 443,8000-8002", 0, 65535, "port") == [range(80, 81), range(443, 444), range(8000, 8003)]
    for bad in ("abc", "90-80", "70000", "", ",", "1-2-3", "-5"):
        with pytest.raises(FilterError):
            parse_int_ranges(bad, 0, 65535, "port")


def test_connection_filter():
    conn = make_conn(pid=1234, name="Firefox", rip="192.168.1.20", rp=8443, direction="out")
    assert ConnectionFilter.from_config({}).matches(conn)
    assert not ConnectionFilter.from_config({}).active

    def f(**cfg):
        return ConnectionFilter.from_config(cfg).matches(conn)
    assert f(filter_process="1-2000") and not f(filter_process="1-500")
    assert f(filter_name="fire,chrome") and not f(filter_name="chrome")
    assert f(filter_port="443,8000-8999") and not f(filter_port="443")
    assert f(filter_ip="192.168.1.0/24") and f(filter_ip="10.0.0.1,192.168.1.20")
    assert not f(filter_ip="10.0.0.0/8") and not f(filter_ip="2001:db8::/32")
    assert f(filter_connection="out") and not f(filter_connection="in")
    assert f(filter_alert=["normal"]) and not f(filter_alert=["suspicious", "malicious"])
    conn.suspicious, conn.threat_level = True, 2
    assert f(filter_alert=["suspicious,malicious"]) and not f(filter_alert=["normal"])

    for bad in ({"filter_ip": "999.1.1.1"}, {"filter_port": "x"}, {"filter_alert": ["weird"]},
                {"filter_process": "a-b"}, {"filter_name": " , "}):
        with pytest.raises(FilterError):
            ConnectionFilter.from_config(bad)


def test_matches_search():
    conn = make_conn(pid=1234, name="com.apple.Safari", lip="fe80::1", lp=50123,
                     rip="2a00:1450::200e", rp=443, direction="out")
    host = "fra16s50-in-x0e.1e100.net"

    def m(query, status="active"):
        return matches_search(conn, query, status, host)

    assert m("") and m("   ")
    assert m("safari") and m("com.apple") and m("name:safari") and not m("firefox")
    assert m("443") and m("port:443") and not m("port:501") and not m("port:80") and not m("80")
    assert m("pid:123") and m("1234") and not m("pid:99")
    assert m("ipv6:2a00") and m("ipv6:fe80") and m("ip:1450") and m("2a00:1450")
    assert not m("ipv4:2a00") and not m("ipv6:")
    assert m("host:1e100") and m("1e100.net") and not m("host:example")
    assert m("active") and not m("new") and m("new", status="new") and not m("active", status=None)
    assert m("outbound") and m("out") and not m("inbound")
    assert m("normal") and not m("suspicious") and not m("trusted")
    assert m("safari 443 outbound") and not m("safari 80")

    conn.suspicious, conn.threat_level = True, 1
    assert m("suspicious") and not m("malicious") and not m("normal")
    conn.threat_level = 2
    assert m("malicious") and not m("suspicious")

    v4 = make_conn(rip="10.1.2.3", lip="10.0.0.5")
    assert matches_search(v4, "ipv4:10.1") and not matches_search(v4, "ipv6:10")


# ------------------------------------------------------------------- tracker

A = dict(pid=1, name="awget", lp=50001, rp=443)
B = dict(pid=2, name="beta", lp=50002, rp=22)
C = dict(pid=3, name="nc", lp=50003, rp=4444)


def make_tracker(specs, **config):
    collector = FakeCollector(specs)
    config = {"delay_new": 10, "delay_closed": 10, **config}
    tracker = ConnectionTracker(config, collector=collector, traffic_monitor=FakeTraffic(),
                                security_monitor=SecurityMonitor(quiet=True))
    return tracker, collector


def statuses(view):
    return [(r.conn.process_name, r.status) for r in view.rows]


def test_tracker_lifecycle():
    tracker, collector = make_tracker([A, B])

    tracker.poll(now=1000)
    # What is already there at startup is the baseline, not "new"
    assert statuses(tracker.view(now=1000)) == [("awget", "ACTIVE"), ("beta", "ACTIVE")]

    collector.specs = [A, C]
    tracker.poll(now=1001)
    view = tracker.view(now=1001)
    assert statuses(view) == [("nc", "NEW"), ("awget", "ACTIVE"), ("beta", "CLOSED")]
    assert (view.active, view.new, view.closed, view.suspicious) == (2, 1, 1, 1)

    # first_seen survives the object being rebuilt on every poll
    tracker.poll(now=1005)
    alpha = next(r.conn for r in tracker.view(now=1005).rows if r.conn.process_name == "awget")
    assert alpha.first_seen == 1000 and alpha.last_seen == 1005 and alpha.duration == 5

    tracker.poll(now=1012)
    assert statuses(tracker.view(now=1012)) == [("awget", "ACTIVE"), ("nc", "ACTIVE")]
    assert tracker.new_connections == {} and tracker.closed_connections == {}   # pruned

    # A closed connection that comes back is active again, not listed twice
    collector.specs = [A]
    tracker.poll(now=1013)
    collector.specs = [A, C]
    tracker.poll(now=1014)
    assert statuses(tracker.view(now=1014)) == [("nc", "NEW"), ("awget", "ACTIVE")]


def test_tracker_view_filters_and_search():
    tracker, _ = make_tracker([A, B, C])
    tracker.poll(now=1000)
    only_ssh = ConnectionFilter.from_config({"filter_port": "22"})
    assert statuses(tracker.view(now=1000, conn_filter=only_ssh)) == [("beta", "ACTIVE")]
    assert statuses(tracker.view(now=1000, search="suspicious")) == [("nc", "ACTIVE")]
    view = tracker.view(now=1000, search="host:example",
                        resolve=lambda ip: "www.example.com" if ip else ip)
    assert len(view.rows) == 3


def test_tracker_pause_and_reset():
    tracker, collector = make_tracker([A])
    tracker.poll(now=1000)
    tracker.paused = True
    collector.specs = [A, B]
    tracker.poll(now=1001)
    assert statuses(tracker.view(now=1001)) == [("awget", "ACTIVE")]
    tracker.paused = False
    tracker.poll(now=1002)
    assert ("beta", "NEW") in statuses(tracker.view(now=1002))

    tracker.reset()
    assert tracker.view(now=1003).rows == []
    tracker.poll(now=1003)
    assert statuses(tracker.view(now=1003)) == [("awget", "ACTIVE"), ("beta", "ACTIVE")]


def test_tracker_poll_error_keeps_state():
    tracker, collector = make_tracker([A])
    tracker.poll(now=1000)
    collector.error = RuntimeError("boom")
    with pytest.raises(RuntimeError):
        tracker.poll(now=1001)
    assert statuses(tracker.view(now=1001)) == [("awget", "ACTIVE")]
    collector.error = None
    tracker.poll(now=1002)   # lock was released


# ----------------------------------------------------------------------- dns

def test_dns_resolver_is_non_blocking(monkeypatch):
    import threading
    import time
    release = threading.Event()

    def slow(ip):
        release.wait(5)
        return f"host-{ip}"
    monkeypatch.setattr(DNSResolver, "_resolve_dns", staticmethod(slow))

    resolver = DNSResolver(max_workers=2)
    start = time.time()
    assert resolver.resolve("1.1.1.1") == "1.1.1.1"
    assert resolver.resolve("1.1.1.1") == "1.1.1.1"
    assert time.time() - start < 0.5
    release.set()
    for _ in range(100):
        if resolver.resolve("1.1.1.1") != "1.1.1.1":
            break
        time.sleep(0.02)
    assert resolver.resolve("1.1.1.1") == "host-1.1.1.1"
    resolver.shutdown()
    assert resolver.resolve("2.2.2.2") == "2.2.2.2"

    assert DNSResolver(enable_resolution=False).resolve("9.9.9.9") == "9.9.9.9"


# -------------------------------------------------------------------- export

def test_exports(tmp_path):
    conn = make_conn(name="nc", rp=4444)
    monitor = SecurityMonitor(quiet=True)
    monitor.check_connections({conn.key: conn})
    conns = {conn.key: conn}

    for fmt in ("csv", "json", "yaml"):
        path = tmp_path / f"out.{fmt}"
        assert export_connections(conns, str(path), fmt) == 1
        assert "4444" in path.read_text()
    assert export_connections({}, str(tmp_path / "empty.json"), "json") == 0
    assert json.loads((tmp_path / "empty.json").read_text()) == []

    apath = tmp_path / "alerts.yaml"
    assert export_alerts(monitor.alert_history, str(apath), "yaml") == 1
    import yaml
    loaded = yaml.safe_load(apath.read_text())
    assert loaded[0]["details"]["connection_key"] == list(conn.key)

    with pytest.raises(ExportError):
        export_connections(conns, str(tmp_path / "no" / "dir" / "x.csv"), "csv")
    with pytest.raises(ExportError):
        export_connections(conns, str(tmp_path / "x.bin"), "xml")


def test_cli_validation_and_export(tmp_path, monkeypatch, capsys):
    from wtfcalls import cli as wtfcalls
    for argv in (["-ft", "abc"], ["-e", "csv"], ["-o", "x"], ["-c", "missing.yaml"],
                 ["-4", "-6"], ["-p", "0"], ["-d", "-1"], ["-fa", "bogus"]):
        with pytest.raises(SystemExit) as exc:
            wtfcalls.parse_arguments(argv)
        assert exc.value.code == 2

    collector = FakeCollector([A, C])
    monkeypatch.setattr(wtfcalls, "ConnectionTracker",
                        lambda config, **kw: ConnectionTracker(config, collector=collector,
                                                               traffic_monitor=FakeTraffic(), **kw))
    out, alerts = tmp_path / "c.json", tmp_path / "a.json"
    assert wtfcalls.main(["-e", "json", "-o", str(out), "-a", str(alerts), "-fn", "nc"]) == 0
    assert [c["process_name"] for c in json.loads(out.read_text())] == ["nc"]
    exported = json.loads(alerts.read_text())
    assert len(exported) == 1 and exported[0]["details"]["remote_port"] == 4444
    assert "Exported 1 connections" in capsys.readouterr().out


def test_noisy_rule_is_opt_in(tmp_path):
    def verdict(intel, **spec):
        conn = make_conn(**spec)
        intel.analyze_connection(conn)
        return conn

    default = ThreatIntelligence()
    assert not verdict(default, name="Telegram", rp=443).suspicious
    assert not verdict(default, name="python3", rp=443).suspicious
    assert not verdict(default, name="node", rp=8000).suspicious
    shell = verdict(default, name="bash", rp=8000)
    assert shell.suspicious and shell.context['rules'][0][0] == "Unusual subprocess connections"

    cfg = tmp_path / "sec.yaml"
    cfg.write_text("enable_rules: ['non-browser on http/https', 'No such rule']\n"
                   "disable_rules: ['Suspicious port']\n")
    custom = ThreatIntelligence(str(cfg))
    assert verdict(custom, name="Telegram", rp=443).suspicious
    assert not verdict(custom, name="firefox", rp=443).suspicious
    assert not verdict(custom, name="nc", rp=4444).suspicious


def test_traffic_rate(monkeypatch):
    import wtfcalls.traffic as traffic_module
    monitor = TrafficMonitor()
    monitor.available = True
    clock = [100.0]
    monkeypatch.setattr(traffic_module.time, "time", lambda: clock[0])
    key4 = ("192.168.1.10", 50000, "93.184.216.34", 443)
    for sent, received in ((0, 0), (1000, 4000), (2000, 8000)):
        conn = make_conn()
        monkeypatch.setattr(monitor, "_collect", lambda s=sent, r=received: {key4: (s, r)})
        monitor.update({conn.key: conn})
        clock[0] += 2.0
    assert (conn.rate_sent, conn.rate_received) == (500.0, 2000.0)


def test_process_control_guards():
    import os
    import signal
    import subprocess
    import sys
    import time
    from wtfcalls.process_control import ProcessControlError, resolve_target, signal_target

    for pid in (0, -1, None, 1, os.getpid()):
        with pytest.raises(ProcessControlError):
            resolve_target(pid)

    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    try:
        # The connection was seen long before this process started: PID was reused
        with pytest.raises(ProcessControlError, match="different, newer process"):
            resolve_target(proc.pid, connection_first_seen=time.time() - 3600)

        target = resolve_target(proc.pid, connection_first_seen=time.time())
        assert target.pid == proc.pid
        assert signal_target(target) == "SIGTERM"
        assert proc.wait(timeout=5) == -signal.SIGTERM

        with pytest.raises(ProcessControlError, match="already exited"):
            signal_target(target, force=True)
        with pytest.raises(ProcessControlError, match="no longer exists"):
            resolve_target(proc.pid)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()


def test_alert_lifecycle_and_context(tmp_path):
    calls = []

    def inspector(pid):
        calls.append(pid)
        return {'user': 'bob', 'exe': '/bin/nc', 'cmdline': 'nc host 4444', 'cwd': '/',
                'started': 1700000000.0, 'parent_pid': 1, 'parent_name': 'init'}

    monitor = SecurityMonitor(quiet=True, process_inspector=inspector)

    def poll(*conns):
        return monitor.check_connections({c.key: c for c in conns})

    first = make_conn(name="nc", rp=4444)
    first.update_traffic(10, 20)
    (alert,) = poll(first)
    details = alert['details']
    assert alert['id'] == 1 and alert['level'] == 'warning'
    assert "Suspicious port" in alert['message']
    assert details['rules'] == [{'name': 'Suspicious port',
                                 'description': 'Connection to potentially suspicious port',
                                 'threat_level': 1}]
    assert details['process_info']['user'] == 'bob' and details['process_info']['parent_name'] == 'init'
    assert (details['state'], details['ended']) == ('active', None)
    assert (details['bytes_sent'], details['bytes_received'], details['traffic_measured']) == (10, 20, True)
    assert details['protocol'] == 'tcp' and details['direction'] == 'out'

    # Still flagged: same alert, updated; the process is not inspected again
    again = make_conn(name="nc", rp=4444)
    again.update_traffic(500, 600)
    assert poll(again) == []
    assert len(monitor.alert_history) == 1 and calls == [100]
    assert (details['bytes_sent'], details['bytes_received']) == (500, 600)
    assert details['last_seen'] >= details['first_seen']

    # Escalation: the remote address becomes known as malicious
    monitor.threat_intel.known_malicious_ips.add(first.rip)
    assert poll(make_conn(name="nc", rp=4444)) == []
    assert alert['level'] == 'critical' and details['threat_level'] == 2
    assert [r['name'] for r in details['rules']] == ['Suspicious port', 'Known malicious IP']

    # No longer flagged while the connection is still there: cleared
    monitor.threat_intel.known_malicious_ips.clear()
    monitor.threat_intel.trusted_processes.add("nc")
    assert poll(make_conn(name="nc", rp=4444)) == []
    assert details['state'] == 'cleared' and details['ended'] is not None

    # Flagged again later: a new alert; then the connection disappears: closed
    monitor.threat_intel.trusted_processes.clear()
    (second,) = poll(make_conn(name="nc", rp=4444))
    assert second['id'] == 2 and len(monitor.alert_history) == 2
    poll()
    assert second['details']['state'] == 'closed'

    # Export keeps the context and stays loadable
    import yaml
    for fmt in ("json", "yaml"):
        path = tmp_path / f"alerts.{fmt}"
        assert export_alerts(monitor.alert_history, str(path), fmt) == 2
        loaded = json.loads(path.read_text()) if fmt == "json" else yaml.safe_load(path.read_text())
        assert loaded[0]['details']['process_info']['cmdline'] == 'nc host 4444'
        assert loaded[0]['details']['rules'][1]['name'] == 'Known malicious IP'
        assert loaded[0]['details']['process_info']['started'].startswith("20")
        assert loaded[1]['details']['state'] == 'closed' and loaded[1]['details']['ended'].startswith("20")
    assert alert['details']['process_info']['started'] == 1700000000.0     # export did not mutate


def test_describe_process():
    import os
    from wtfcalls.process_control import describe_process
    info = describe_process(os.getpid())
    assert info['user'] and info['exe'] and "pytest" in info['cmdline']
    assert info['parent_pid'] == os.getppid() and info['started'] > 0
    empty = describe_process(0)
    assert set(empty) == set(info) and all(v is None for v in empty.values())
    assert all(v is None for v in describe_process(2**22 + 12345).values())


def test_collector_sees_real_sockets_and_their_direction():
    """Real sockets of this test process: listener, inbound and outbound side"""
    import os
    import socket
    from wtfcalls.collector import EnhancedConnectionCollector

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    client = socket.create_connection(("127.0.0.1", port))
    accepted, _ = server.accept()
    try:
        collector = EnhancedConnectionCollector({})
        connections = collector.get_connections()
        mine = [c for c in connections.values() if c.pid == os.getpid() and port in (c.lp, c.rp)]
        by_local_port = {c.lp: c for c in mine}
        client_port = client.getsockname()[1]

        assert set(by_local_port) == {port, client_port}
        assert by_local_port[port].direction == "in"            # accepted side
        assert by_local_port[client_port].direction == "out"    # connecting side
        assert all(c.proto == "tcp" and c.lip == "127.0.0.1" and c.rip == "127.0.0.1" for c in mine)
        assert all(c.process_name and c.process_name != "<Unknown>" for c in mine)

        listeners = [e for e in collector.last_listening if e['port'] == port]
        assert [(e['proto'], e['ip'], e['pid']) for e in listeners] == [("tcp", "127.0.0.1", os.getpid())]

        tracker = ConnectionTracker({}, collector=collector, traffic_monitor=FakeTraffic(),
                                    security_monitor=SecurityMonitor(quiet=True))
        tracker.poll()
        entry = next(e for e in tracker.listening_sockets() if e['port'] == port)
        assert entry['exposure'] == 'local' and entry['connections'] == 1
    finally:
        for sock in (accepted, client, server):
            sock.close()


def test_listening_sockets_order_and_counts():
    collector = FakeCollector([dict(pid=5, name="sshd", lp=22, rp=50000, direction="in"),
                               dict(pid=5, name="sshd", lp=22, rp=50001, direction="in"),
                               dict(pid=9, name="awget", lp=40000, rp=22, direction="out")])
    collector.last_listening = [
        {'pid': 7, 'name': 'cupsd', 'proto': 'tcp', 'ip': '127.0.0.1', 'port': 631},
        {'pid': 8, 'name': 'app', 'proto': 'tcp', 'ip': '192.168.1.10', 'port': 8000},
        {'pid': 5, 'name': 'sshd', 'proto': 'tcp', 'ip': '*', 'port': 22},
        {'pid': 6, 'name': 'avahi', 'proto': 'udp', 'ip': '*', 'port': 5353},
        {'pid': 4, 'name': 'local6', 'proto': 'tcp', 'ip': '::1', 'port': 25},
    ]
    tracker = ConnectionTracker({}, collector=collector, traffic_monitor=FakeTraffic(),
                                security_monitor=SecurityMonitor(quiet=True))
    assert tracker.listening_sockets() == []
    tracker.poll()
    entries = tracker.listening_sockets()
    assert [(e['name'], e['exposure'], e['connections']) for e in entries] == [
        ("sshd", "all", 2), ("avahi", "all", 0), ("app", "address", 0),
        ("local6", "local", 0), ("cupsd", "local", 0)]
    tracker.reset()
    assert tracker.listening_sockets() == []


def test_list_open_files(tmp_path):
    import os
    import subprocess
    import sys
    from wtfcalls.process_control import ProcessControlError, list_open_files, resolve_target

    child = subprocess.Popen(
        [sys.executable, "-c",
         "import sys, time; f = open(sys.argv[1], 'w'); print('ready', flush=True); time.sleep(120)",
         str(tmp_path / "held.txt")], stdout=subprocess.PIPE)
    try:
        assert child.stdout.readline().strip() == b"ready"
        target = resolve_target(child.pid)
        files = list_open_files(target)
        held = [f for f in files if f['path'] == str(tmp_path / "held.txt")]
        assert len(held) == 1 and set(held[0]) == {'path', 'fd', 'mode'}
        assert [f['path'] for f in files] == sorted(f['path'] for f in files)

        child.kill()
        child.wait()
        with pytest.raises(ProcessControlError, match="already exited"):
            list_open_files(target)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
        child.stdout.close()


def test_close_connection_guards_and_command(monkeypatch):
    import subprocess
    from wtfcalls import process_control
    from wtfcalls.process_control import ProcessControlError, close_connection

    conn = make_conn(lip="2001:db8::1", lp=50000, rip="2001:db8::2", rp=443)
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, fake_run.rc, fake_run.out, fake_run.err)
    fake_run.rc, fake_run.out, fake_run.err = 0, "ESTAB 0 0 [2001:db8::1]:50000 [2001:db8::2]:443\n", ""
    monkeypatch.setattr(process_control.subprocess, "run", fake_run)

    monkeypatch.setattr(process_control.platform, "system", lambda: "Darwin")
    with pytest.raises(ProcessControlError, match="only supported on Linux"):
        close_connection(conn)
    monkeypatch.setattr(process_control.platform, "system", lambda: "Linux")

    monkeypatch.setattr(process_control.os, "geteuid", lambda: 1000)
    with pytest.raises(ProcessControlError, match="needs root"):
        close_connection(conn)
    monkeypatch.setattr(process_control.os, "geteuid", lambda: 0)

    with pytest.raises(ProcessControlError, match="Only TCP"):
        close_connection(make_conn(proto="udp"))
    assert calls == []                      # nothing was executed so far

    close_connection(conn)
    assert calls == [['ss', '-K', '-H', '-t', '-n', 'src', '[2001:db8::1]', 'sport', '=', ':50000',
                      'dst', '[2001:db8::2]', 'dport', '=', ':443']]
    close_connection(make_conn())
    assert calls[-1][5:] == ['src', '192.168.1.10', 'sport', '=', ':50000',
                             'dst', '93.184.216.34', 'dport', '=', ':443']

    fake_run.out = ""
    with pytest.raises(ProcessControlError, match="Nothing was closed"):
        close_connection(conn)
    fake_run.rc, fake_run.err = 255, "RTNETLINK answers: Operation not supported\n"
    with pytest.raises(ProcessControlError, match="Operation not supported"):
        close_connection(conn)

    def missing(*a, **k):
        raise FileNotFoundError("ss")
    monkeypatch.setattr(process_control.subprocess, "run", missing)
    with pytest.raises(ProcessControlError, match="'ss' tool"):
        close_connection(conn)


@pytest.mark.skipif(__import__("os").geteuid() != 0 or __import__("platform").system() != "Linux",
                    reason="needs root on Linux")
def test_close_connection_for_real():
    """As root: the kernel really aborts exactly the selected connection"""
    import socket
    from wtfcalls.process_control import ProcessControlError, close_connection

    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(2)
    port = server.getsockname()[1]
    victim = socket.create_connection(("127.0.0.1", port))
    victim_peer, _ = server.accept()
    bystander = socket.create_connection(("127.0.0.1", port))
    bystander_peer, _ = server.accept()
    try:
        conn = make_conn(lip="127.0.0.1", lp=victim.getsockname()[1], rip="127.0.0.1", rp=port)
        close_connection(conn)
        with pytest.raises(OSError):
            victim.send(b"x")
        bystander.send(b"still alive")
        assert bystander_peer.recv(32) == b"still alive"
        with pytest.raises(ProcessControlError, match="Nothing was closed"):
            close_connection(conn)
    finally:
        for sock in (victim, victim_peer, bystander, bystander_peer, server):
            sock.close()


# ------------------------------------------------------------------- history

def rounded(points):
    return [None if p is None else (round(p[0], 6), round(p[1], 6)) for p in points]


def test_rate_series_buckets_and_ranges():
    series = RateSeries(1000.0)
    for second in range(1, 121):                     # 2 minutes at 100 B/s out, 300 B/s in
        series.add(1000.0 + second, 100, 300)

    points = series.points(60, 30)
    assert len(points) == 30
    assert all(p == pytest.approx((100, 300)) for p in points)

    # A range longer than the recording: nothing before the start, same rates after it
    points = series.points(240, 24)
    assert points[:12] == [None] * 12
    assert all(p == pytest.approx((100, 300)) for p in points[12:])

    # Coarser tiers hold the same data (1 h is read from the 15 s buckets)
    points = series.points(3600, 60)
    known = [p for p in points if p is not None]
    assert len(known) == 2 and all(p == pytest.approx((100, 300)) for p in known)
    stats = summarize(points, series.totals(3600))
    assert stats['in']['total'] == pytest.approx(36000) and stats['in']['avg'] == pytest.approx(300)
    assert stats['out']['peak'] == pytest.approx(100) and series.totals(60)[2] == 60

    # A sample after a long pause is spread over the pause, not shown as a spike
    series.add(1180.0, 6000, 0)
    assert all(p == pytest.approx((100, 0)) for p in series.points(60, 6))

    # Time after the last sample counts as silence when a later end is asked for
    points = series.points(60, 6, end=1210.0)
    assert rounded(points) == [(100, 0)] * 3 + [(0, 0)] * 3


def test_rate_series_keeps_only_its_capacity():
    series = RateSeries(0.0, tiers=((1.0, 10), (10.0, 6)))
    for second in range(1, 301):
        series.add(float(second), 10, 0)
    assert all(len(tier.buckets) <= tier.capacity + 64 for tier in series._tiers)
    assert all(p == pytest.approx((10, 0)) for p in series.points(10, 5))
    # Beyond what the last tier holds, old data is simply gone
    assert rounded(series.points(60, 6)) == [(10, 0)] * 6


def test_tracker_records_traffic_history():
    RIP = "93.184.216.34"                            # make_conn's default remote address
    tracker, collector = make_tracker([A, B])
    traffic = tracker.traffic_monitor
    a_socket = ("192.168.1.10", A["lp"], RIP, A["rp"])
    traffic.counters[a_socket] = (10_000, 50_000)

    tracker.poll(now=1000)                           # baseline: old totals are not traffic
    traffic.counters[a_socket] = (10_500, 52_000)
    tracker.poll(now=1001)
    tracker.poll(now=1002)                           # nothing transferred
    history = tracker.history
    assert history.started == 1000 and history.ended == 1002
    assert rounded(history.points(None, 2, 2)) == [(500, 2000), (0, 0)]
    assert rounded(history.points((A["pid"], A["name"]), 2, 2)) == [(500, 2000), (0, 0)]
    assert history.points((B["pid"], B["name"]), 2, 2) == [None, None]     # no counters at all

    # A connection that appears later counts from its first byte
    collector.specs = [A, B, C]
    traffic.counters[("192.168.1.10", C["lp"], RIP, C["rp"])] = (300, 0)
    tracker.poll(now=1003)
    assert rounded(history.points(None, 1, 1)) == [(300, 0)]
    assert rounded(history.points((C["pid"], C["name"]), 1, 1)) == [(300, 0)]

    # Counters that only become readable later set a baseline instead of a spike
    traffic.counters[("192.168.1.10", B["lp"], RIP, B["rp"])] = (7_000_000, 0)
    tracker.poll(now=1004)
    assert rounded(history.points(None, 1, 1)) == [(0, 0)]

    # A discarded poll (frozen display) records nothing; reset starts over
    tracker.paused = True
    tracker.poll(now=1005)
    assert history.ended == 1004
    tracker.reset()
    assert history.started is None and history.points(None, 60, 4) == [None] * 4


def test_history_forgets_idle_processes():
    history = TrafficHistory()
    history.MAX_PROCESSES = 3
    for index in range(6):
        history.record(1000.0 + index, (1, 1), {(index, "p"): (1, 1)})
    assert len(history._processes) <= 4 and (5, "p") in history._processes


def test_render_chart():
    assert nice_ceiling(0) == 1024 and nice_ceiling(1500) == 2048 and nice_ceiling(3.5 * 1024**2) == 4 * 1024**2

    points = [None] * 60 + [(1000.0 * i, 4000.0 * i) for i in range(1, 61)]
    for mode in ("both", "in", "out"):
        text = render_chart(points, 70, 16, mode, end=1_700_000_000, seconds=60)
        lines = text.plain.split("\n")
        assert len(lines) == 16 and all(len(line) <= 70 for line in lines)
        assert any(0x2800 < ord(ch) <= 0x28ff for ch in text.plain)
        assert "/s" in lines[0] and ":" in lines[-1]              # scale and clock times
        # The empty first half of the range stays empty
        assert all(not line[10:38].strip("─ ") for line in lines[:-1])

    both = render_chart(points, 70, 16, "both", end=1_700_000_000, seconds=60).plain.split("\n")
    assert "300.0K/s" in both[0] and "60.0K/s" in both[-2]        # each half has its own scale
    assert render_chart([], 70, 16).plain.count("no traffic recorded yet") == 1
    assert "too small" in render_chart(points, 12, 3).plain
    # More or fewer points than columns: still exactly the requested size
    assert len(render_chart(points * 3, 40, 8).plain.split("\n")) == 8


def test_auto_interval():
    pacer = AutoInterval(1.0)
    # Cheap polls and activity: as fast as allowed
    assert pacer.update(0.01, active=True) == 0.25
    # Nothing changes: slower step by step, settling at the idle interval
    steps = [pacer.update(0.01, active=False) for _ in range(12)]
    assert steps == sorted(steps) and steps[0] == pytest.approx(0.31) and steps[-1] == 2.0
    assert pacer.update(0.01, active=True) == 0.25       # activity: fast again at once

    # Expensive polls take at most about a tenth of the time, also when active
    slow = AutoInterval(1.0)
    for _ in range(20):
        interval = slow.update(0.2, active=True)
    assert interval == pytest.approx(2.0)
    for _ in range(40):
        interval = slow.update(5.0, active=False)
    assert interval == 10.0                              # but never slower than the maximum


def test_cli_poll_interval_auto():
    from wtfcalls.cli import parse_arguments
    assert parse_arguments([]).poll_interval == "auto"              # the default
    assert parse_arguments(["-p", "auto"]).poll_interval == "auto"
    assert parse_arguments(["-p", "0.5"]).poll_interval == 0.5
    with pytest.raises(SystemExit):
        parse_arguments(["-p", "fast"])


# --------------------------------------------------------------------- trace

def test_trace_command(monkeypatch):
    import os
    from wtfcalls import trace
    from wtfcalls.trace import TraceError, trace_command

    monkeypatch.setattr(trace.platform, "system", lambda: "Linux")
    monkeypatch.setattr(trace.shutil, "which", lambda name: "/usr/bin/" + name)
    command = trace_command(4242)
    assert command[0] == "/usr/bin/strace" and command[-4:] == ["-p", "4242", "-e", "trace=%network"]
    assert "-f" in command and "-yy" in command
    assert "trace=%file" in trace_command(4242, "file")
    assert "-e" not in trace_command(4242, "all")

    for pid, category, message in ((0, "network", "unknown"), (os.getpid(), "network", "itself"),
                                   (4242, "nope", "category")):
        with pytest.raises(TraceError, match=message):
            trace_command(pid, category)
    monkeypatch.setattr(trace.shutil, "which", lambda name: None)
    with pytest.raises(TraceError, match="strace"):
        trace_command(4242)
    monkeypatch.setattr(trace.platform, "system", lambda: "Darwin")
    with pytest.raises(TraceError, match="Linux"):
        trace_command(4242)


def test_trace_line_styling():
    from wtfcalls.trace import is_permission_error, style_line

    def styled(line):
        text = style_line(line)
        assert text.plain == line                       # nothing is lost or added
        return {line[span.start:span.end]: str(span.style) for span in text.spans}

    ok = styled('[pid 4242] 12:00:01.123456 connect(5<TCP:[10.0.0.2:5123]>, {sa_family=AF_INET}, 16) = 0')
    assert ok["connect"] == "bold cyan" and ok[" = 0"] == "green"
    assert ok["[pid 4242] 12:00:01.123456 "] == "dim"
    failed = styled('12:00:02.000001 openat(AT_FDCWD, "/etc/x[bold]", O_RDONLY) = -1 ENOENT (No such file or directory)')
    assert failed["openat"] == "bold cyan"
    assert failed[" = -1 ENOENT (No such file or directory)"] == "red"
    resumed = styled('[pid 7] 12:00:03.5 <... recvfrom resumed>"data", 96, 0, NULL, NULL) = 4')
    assert resumed["recvfrom"] == "bold cyan"
    assert styled('12:00:04.0 +++ exited with 0 +++')["+++ exited with 0 +++"] == "magenta"
    denied = 'strace: attach: ptrace(PTRACE_SEIZE, 1): Operation not permitted'
    assert styled(denied)[denied] == "yellow" and is_permission_error(denied)
    assert is_permission_error('/usr/bin/' + denied) and not is_permission_error('12:00 read(3, "strace: Operation not permitted")')
    assert styled("something unexpected") == {}
    # A returned descriptor is annotated; " = " inside an argument is not the result
    fd = styled('12:00:05.0 socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3<TCP:[286808]>')
    assert fd[" = 3<TCP:[286808]>"] == "green"
    inner = styled('12:00:06.0 write(1</dev/pts/0>, "a = 1 b", 7) = -1 EIO (Input/output error)')
    assert inner[" = -1 EIO (Input/output error)"] == "red" and len(inner) == 3


# ------------------------------------------------------------------- logfile

def test_log_file_handler_falls_back(tmp_path, monkeypatch):
    import logging
    import os
    from wtfcalls.logfile import LogFileHandler

    if os.geteuid() == 0:
        pytest.skip("root can write everywhere")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o555)
    state = tmp_path / "state"
    monkeypatch.setenv("XDG_STATE_HOME", str(state))

    def log_through(handler, message):
        log = logging.Logger("test")
        log.addHandler(handler)
        log.warning(message)                          # must never raise
        handler.close()

    try:
        # Writable directory: the file appears there, and only when something is logged
        normal = LogFileHandler(str(tmp_path / "a.log"))
        assert not (tmp_path / "a.log").exists()
        log_through(normal, "first")
        assert "first" in (tmp_path / "a.log").read_text()

        # Not writable: the state directory takes over
        moved = LogFileHandler(str(locked / "b.log"))
        log_through(moved, "second")
        assert "second" in (state / "wtfcalls" / "b.log").read_text()
        assert moved.baseFilename == str(state / "wtfcalls" / "b.log") and not moved.disabled

        # Nowhere to write: quiet instead of an exception
        monkeypatch.setenv("XDG_STATE_HOME", str(locked / "nope"))
        silent = LogFileHandler(str(locked / "c.log"))
        log_through(silent, "third")
        log_through(silent, "fourth")
        assert silent.disabled
    finally:
        locked.chmod(0o755)


def test_alert_logging_survives_unwritable_directory(tmp_path, monkeypatch):
    """A poll must not fail because the alert log cannot be written (root on a network share)"""
    import logging
    import os
    from wtfcalls import security

    if os.geteuid() == 0:
        pytest.skip("root can write everywhere")
    locked = tmp_path / "locked"
    locked.mkdir()
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.chdir(locked)
    alert_log = logging.getLogger("wtfcalls.security")
    saved = alert_log.handlers[:]
    alert_log.handlers.clear()                         # as in a freshly started program
    locked.chmod(0o555)
    try:
        tracker = ConnectionTracker({}, collector=FakeCollector([C]), traffic_monitor=FakeTraffic(),
                                    security_monitor=SecurityMonitor(quiet=True))
        assert len(tracker.poll(now=1000)) == 1        # the suspicious nc connection
        assert "nc" in (tmp_path / "state" / "wtfcalls" / "wtfcalls_security.log").read_text()
    finally:
        locked.chmod(0o755)
        for handler in alert_log.handlers:
            handler.close()
        alert_log.handlers[:] = saved
