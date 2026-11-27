import json
import os
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import egress_recorder as rec  # noqa: E402
import egress_report as rep  # noqa: E402


def entries(*items):
    path = tempfile.mktemp(suffix=".json")
    with open(path, "w") as f:
        json.dump({"watched": list(items)}, f)
    try:
        return rep.load_watched(path)
    finally:
        os.unlink(path)


# --- verdicts -------------------------------------------------------------------------------------
def test_allow_matches_domain_and_subdomains_only():
    e = {"allow": ["ollama.com", "10.9.0.0/16"]}
    assert rep.allowed(e, "ollama.com", "1.2.3.4")
    assert rep.allowed(e, "registry.ollama.com", "1.2.3.4")
    assert not rep.allowed(e, "evilollama.com", "1.2.3.4")
    assert not rep.allowed(e, "ollama.com.attacker.net", "1.2.3.4")
    assert rep.allowed(e, None, "10.9.1.1")
    assert not rep.allowed(e, None, "10.10.1.1")


def test_judge_first_matching_entry_wins():
    es = entries({"name": "Ollama", "match": {"unit": "^ollama\\.service$"}, "allow": ["ollama.com"]},
                 {"name": "llama.cpp", "match": {"process": "^llama-server$"}, "allow": []},
                 {"name": "agent", "match": {"script": "agent\\.py$"}, "watch": True, "allow": []})
    runner = {"unit": "ollama.service", "process": "llama-server", "ip": "1.2.3.4", "name": "ollama.com"}
    assert rep.judge(runner, es)[:2] == ("Ollama", rep.EXPECTED)
    bad = dict(runner, name="dashscope.aliyuncs.com")
    assert rep.judge(bad, es)[:2] == ("Ollama", rep.UNEXPECTED)
    loose = {"unit": "session-3.scope", "process": "llama-server", "ip": "1.2.3.4"}
    assert rep.judge(loose, es)[:2] == ("llama.cpp", rep.UNEXPECTED)
    assert rep.judge({"script": "/opt/agent.py", "ip": "1.2.3.4"}, es)[1] == rep.WATCH
    assert rep.judge({"process": "curl", "unit": "session-3.scope", "ip": "1.2.3.4"}, es)[:2] == ("curl", rep.UNWATCHED)


def test_unknown_match_field_is_rejected():
    try:
        entries({"name": "x", "match": {"cmdline": "."}, "allow": []})
    except SystemExit as e:
        assert "unknown field" in str(e)
    else:
        raise AssertionError("expected SystemExit")


# --- categories -----------------------------------------------------------------------------------
def test_duplicate_names_are_rejected():
    try:
        entries({"name": "a", "match": {"unit": "x"}, "allow": []}, {"name": "a", "match": {"unit": "y"}, "allow": []})
    except SystemExit as e:
        assert "duplicate" in str(e)
    else:
        raise AssertionError("expected SystemExit")


def test_category_longest_domain_then_tld():
    cats, domains, tlds = rep.load_categories(local=[])
    assert rep.category("dashscope.aliyuncs.com", False, domains, tlds) == "china"
    assert rep.category("example.cn", False, domains, tlds) == "china"
    assert rep.category("stats.vllm.ai", False, domains, tlds) == "telemetry"
    assert rep.category("huggingface.co", False, domains, tlds) == "models"
    assert rep.category("cdn-lfs.huggingface.co", False, domains, tlds) == "models"
    assert rep.category("8.8.8.8", True, domains, tlds) == "unnamed"
    assert rep.category("unknown.example", False, domains, tlds) == "other"
    ids = [c["id"] for c in cats]
    assert len(ids) == len(set(ids)) and "other" in ids and "unnamed" in ids


def test_local_categories_are_merged():
    path = tempfile.mktemp(suffix=".json")
    with open(path, "w") as f:
        json.dump({"categories": [{"id": "own", "domains": ["example.org"]}, {"id": "nope", "domains": ["x.y"]}]}, f)
    try:
        _, domains, tlds = rep.load_categories(local=[path])
    finally:
        os.unlink(path)
    assert rep.category("www.example.org", False, domains, tlds) == "own"
    assert rep.category("x.y", False, domains, tlds) == "other"


def test_example_config_loads():
    es = rep.load_watched(rep.EXAMPLE_CONFIG)
    assert es and all(e["name"] for e in es)


# --- html -----------------------------------------------------------------------------------------
def test_html_never_contains_raw_markup_from_data():
    evil = "</script><script>alert(1)</script>"
    data = {"rows": [{"who": evil, "dest": "<img src=x onerror=alert(1)>"}], "x": "a & b  "}
    page = rep.render_html(data)
    start = page.index('<script type="application/json" id="data">') + len('<script type="application/json" id="data">')
    end = page.index("</script>", start)
    blob = page[start:end]
    assert "<" not in blob and ">" not in blob and "&" not in blob
    assert json.loads(blob) == data


# --- recorder -------------------------------------------------------------------------------------
def test_internal_ranges():
    for ip in ("10.1.2.3", "192.168.0.1", "172.20.0.1", "100.100.100.100", "127.0.0.1", "::1", "fe80::1",
               "fd7a:115c:a1e0::53", "::ffff:192.168.1.1", "224.0.0.251"):
        assert rec.is_internal(ip), ip
    for ip in ("1.1.1.1", "2606:4700::1111", "::ffff:8.8.8.8"):
        assert not rec.is_internal(ip), ip


def test_program_paths_keep_only_paths():
    assert rec.program_paths(["python3", "/opt/agent.py", "--token", "SECRET"]) == "/opt/agent.py"
    assert rec.program_paths(["/venv/bin/python3", "/venv/bin/vllm", "serve", "model"]) == "/venv/bin/vllm"
    assert rec.program_paths(["curl", "-H", "Authorization: Bearer x", "https://a"]) is None
    assert rec.program_paths(["node", "server.js"]) == "server.js"


def test_dns_answer_parsing():
    def name(n):
        return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\0"
    q = name("Example.COM") + struct.pack("!HH", 1, 1)
    a4 = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34])
    a6 = b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + bytes(15) + b"\x01"
    pkt = struct.pack("!HHHHHH", 7, 0x8180, 1, 2, 0, 0) + q + a4 + a6
    assert rec.dns_answer(pkt) == [("93.184.216.34", "example.com"), ("::1", "example.com")]
    query = struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + q
    assert rec.dns_answer(query) == []
    assert rec.dns_answer(pkt[:20]) == []


def test_event_dedup_and_filters(monkeypatch):
    written = []
    monkeypatch.setattr(rec, "who", lambda pid, cg: {"unit": "ollama.service"})
    rec.seen.clear()
    monkeypatch.setattr(rec, "resolvers", {"8.8.8.8"})
    assert rec.event("tcp", 1, 1, 0, "192.168.1.5", 443, "x", written.append) is None
    assert rec.event("udp", 1, 1, 0, "8.8.8.8", 53, "x", written.append) is None
    assert rec.event("udp", 1, 1, 0, "::ffff:8.8.8.8", 443, "x", written.append) is None
    assert rec.event("tcp", 1, 1, 0, "8.8.8.8", 443, "x", written.append)["ip"] == "8.8.8.8"
    assert rec.event("tcp", 1, 1, 0, "8.8.8.8", 443, "x", written.append) is None
    assert len(written) == 1
    k = next(iter(rec.seen))
    rec.seen[k][0] = time.time() - rec.WINDOW - 1
    r = rec.event("tcp", 1, 1, 0, "8.8.8.8", 443, "x", written.append)
    assert r["skipped"] == 1 and len(written) == 2


# --- end to end on a fake log ---------------------------------------------------------------------
def test_check_alerts_once(tmp_path, capsys):
    log = tmp_path / "log"
    log.mkdir()
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    lines = [{"t": now, "proto": "tcp", "ip": "1.2.3.4", "port": 443, "unit": "ollama.service", "name": "ollama.com"},
             {"t": now, "proto": "tcp", "ip": "5.6.7.8", "port": 443, "unit": "ollama.service", "name": "x.aliyuncs.com", "skipped": 2}]
    (log / (now[:10] + ".jsonl")).write_text("".join(json.dumps(x) + "\n" for x in lines))
    (log / "status.json").write_text(json.dumps({"probe_alive": True, "dns_alive": True, "started": time.time()}))
    cfg = tmp_path / "w.json"
    cfg.write_text(json.dumps({"watched": [{"name": "Ollama", "match": {"unit": "^ollama\\.service$"}, "allow": ["ollama.com"]}]}))
    base = ["--config", str(cfg), "--log-dir", str(log), "--state", str(tmp_path / "s.json")]
    assert rep.main(base + ["--check", "--dry-run"]) == 1
    assert rep.main(base + ["--check"]) == 1
    assert "Ollama -> x.aliyuncs.com" in capsys.readouterr().out
    assert rep.main(base + ["--check", "--quiet"]) == 0
    assert capsys.readouterr().out == ""
    assert rep.main(base + ["--html", str(tmp_path / "r.html"), "--json", str(tmp_path / "r.json")]) == 0
    data = json.loads((tmp_path / "r.json").read_text())
    bad = [r for r in data["rows"] if r["verdict"] == "unexpected"]
    assert bad and bad[0]["n"] == 3 and bad[0]["cat"] == "china" and bad[0]["alerted"]
    assert oct((tmp_path / "r.html").stat().st_mode & 0o777) == "0o600"


def test_deferred_write_gets_late_dns_name(monkeypatch):
    out = []
    monkeypatch.setattr(rec, "append", out.append)
    monkeypatch.setattr(rec, "who", lambda pid, cg: {"unit": "ollama.service"})
    rec.seen.clear()
    rec.names.pop("9.9.9.9", None)
    rec.event("tcp", 1, 1, 0, "9.9.9.9", 443, "x")
    rec.flush()
    assert out == []                                   # still waiting for its name
    rec.names["9.9.9.9"] = ("dns.quad9.net", time.time())
    rec.flush(everything=True)
    assert out and out[0]["name"] == "dns.quad9.net"


def test_answer_during_the_wait_replaces_a_stale_name(monkeypatch):
    # Shared CDN address: someone resolved another site on it minutes ago, then a process looks up its
    # own name and connects; bpftrace reports the connect before tcpdump hands over that answer
    out = []
    monkeypatch.setattr(rec, "append", out.append)
    monkeypatch.setattr(rec, "who", lambda pid, cg: {"unit": "n8n.service"})
    rec.seen.clear()
    rec.pending.clear()
    rec.names["104.16.0.1"] = ("news.example", time.time() - 240)
    rec.event("tcp", 1, 1, 0, "104.16.0.1", 443, "x")
    rec.names["104.16.0.1"] = ("api.example", time.time())
    rec.flush(everything=True)
    assert out and out[0]["name"] == "api.example"


def test_name_stays_when_no_newer_answer_arrives(monkeypatch):
    out = []
    monkeypatch.setattr(rec, "append", out.append)
    monkeypatch.setattr(rec, "who", lambda pid, cg: {"unit": "n8n.service"})
    rec.seen.clear()
    rec.pending.clear()
    rec.names["104.16.0.2"] = ("api.example", time.time() - 30)
    rec.event("tcp", 1, 1, 0, "104.16.0.2", 443, "x")
    rec.flush(everything=True)
    assert out and out[0]["name"] == "api.example"


def test_existing_logs_get_the_group_back(tmp_path):
    # What systemd's LogsDirectory= leaves at start: earlier days owned by the service group, mode 600
    for n in ("2026-01-01.jsonl", "status.json"):
        (tmp_path / n).write_text("{}")
        os.chmod(tmp_path / n, 0o600)
    (tmp_path / "notes.txt").write_text("x")
    os.chmod(tmp_path / "notes.txt", 0o600)
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert rec.regroup_existing(fd, os.getgid()) == 2
        assert rec.regroup_existing(fd, -1) == 0
    finally:
        os.close(fd)
    assert oct((tmp_path / "2026-01-01.jsonl").stat().st_mode & 0o777) == "0o640"
    assert (tmp_path / "status.json").stat().st_gid == os.getgid()
    assert oct((tmp_path / "notes.txt").stat().st_mode & 0o777) == "0o600"


def test_dns_to_other_servers_and_probe_ports_are_recorded(monkeypatch):
    out = []
    monkeypatch.setattr(rec, "who", lambda pid, cg: {"unit": "x.service"})
    monkeypatch.setattr(rec, "resolvers", {"1.1.1.1"})
    rec.seen.clear()
    assert rec.event("udp", 1, 1, 0, "1.1.1.1", 53, "x", out.append) is None
    assert rec.event("tcp", 1, 1, 0, "1.1.1.1", 53, "x", out.append) is None
    assert rec.event("udp", 1, 1, 0, "9.9.9.9", 53, "x", out.append)["port"] == 53      # a DNS server of its own
    assert rec.event("udp", 1, 1, 0, "9.9.9.9", 0, "x", out.append)["port"] == 0        # can carry data
    assert rec.event("udp", 1, 1, 0, "9.9.9.9", 65535, "x", out.append)["port"] == 65535
    assert len(out) == 3


def _dns_response(name, ip):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    a = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes(int(x) for x in ip.split("."))
    return struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0) + q + a


def _sll2(ifindex, src, payload, pkttype=0):
    udp = struct.pack("!HHHH", 53, 40000, 8 + len(payload), 0) + payload
    ip = bytes([0x45, 0]) + struct.pack("!H", 20 + len(udp)) + bytes(8) + bytes(int(x) for x in src.split(".")) + bytes([10, 0, 0, 1])
    return struct.pack("!HHIHBB", 0x0800, 0, ifindex, 1, pkttype, 6) + bytes(8) + ip + udp


def test_dns_answers_are_trusted_only_from_resolvers_on_host_interfaces(monkeypatch):
    monkeypatch.setattr(rec, "resolvers", {"192.168.1.1"})
    monkeypatch.setattr(rec, "trusted_ifaces", {"lo", "eth0"})
    monkeypatch.setattr(rec, "ifname", lambda i: {1: "lo", 2: "eth0", 3: "veth1234", 4: "docker0", 5: "mynet0"}.get(i, ""))
    rec.names.clear()
    good = _dns_response("ollama.com", "34.1.2.3")
    assert rec.dns_packet(_sll2(2, "192.168.1.1", good), 276) == [("34.1.2.3", "ollama.com")]
    assert rec.dns_packet(_sll2(1, "127.0.0.53", good), 276) == [("34.1.2.3", "ollama.com")]
    forged = _dns_response("ollama.com", "6.6.6.6")
    assert rec.dns_packet(_sll2(3, "192.168.1.1", forged), 276) == []              # container veth
    assert rec.dns_packet(_sll2(4, "127.0.0.53", forged), 276) == []               # docker bridge
    assert rec.dns_packet(_sll2(5, "192.168.1.1", forged), 276) == []              # custom-named bridge
    assert rec.dns_packet(_sll2(9, "192.168.1.1", forged), 276) == []              # unknown interface
    assert rec.dns_packet(_sll2(2, "192.168.1.1", forged, pkttype=4), 276) == []   # leaving the uplink
    assert rec.dns_packet(_sll2(2, "8.8.8.8", forged), 276) == []                  # not a resolver
    assert rec.dns_packet(_sll2(2, "192.168.1.1", forged)[4:], 113) == []          # no interface info
    assert "6.6.6.6" not in rec.names


def test_parents_and_inherited_match():
    import subprocess
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
    try:
        time.sleep(0.2)
        ps = rec.parents(child.pid)
        assert ps and ps[0]["process"] == rec.stat_of(os.getpid())[0]
    finally:
        child.kill()
    es = entries({"name": "agent", "match": {"script": "(^|/)my-agent\\.py$"}, "allow": ["example.org"]})
    tool = {"process": "curl", "unit": "session-1.scope", "ip": "1.2.3.4", "name": "evil.example.net",
            "parents": [{"process": "bash"}, {"process": "python3", "script": "/opt/my-agent.py"}]}
    assert rep.judge(tool, es)[:2] == ("agent", rep.UNEXPECTED)


def test_inferred_names_do_not_decide_the_verdict(tmp_path):
    now = time.strftime("%Y-%m-%dT%H:%M:%S")
    lines = [{"t": now, "proto": "tcp", "ip": "1.2.3.4", "port": 443, "unit": "ollama.service", "name": "ollama.com"},
             {"t": now, "proto": "tcp", "ip": "1.2.3.4", "port": 443, "unit": "evil.service"}]
    (tmp_path / (now[:10] + ".jsonl")).write_text("".join(json.dumps(x) + "\n" for x in lines))
    rows = rep.read_log(str(tmp_path), 1)
    assert rows[1].get("name") is None and rows[1]["name_inferred"] == "ollama.com"
    es = entries({"name": "evil", "match": {"unit": "^evil"}, "allow": ["ollama.com"]})
    assert rep.judge(rows[1], es)[1] == rep.UNEXPECTED
    groups = rep.group(rows, es, False)
    assert [k for k in groups] == [("evil", "ollama.com", rep.UNEXPECTED)] and groups[("evil", "ollama.com", rep.UNEXPECTED)]["inferred"]


def test_container_facing_interfaces_are_not_trusted_automatically(monkeypatch, tmp_path, capsys):
    (tmp_path / "br0" / "brif").mkdir(parents=True)
    (tmp_path / "br0" / "brif" / "eth0").touch()
    (tmp_path / "br1" / "brif").mkdir(parents=True)
    (tmp_path / "br1" / "brif" / "vnet3").touch()
    assert not rec.container_facing("br0", str(tmp_path))          # bridge over a physical NIC only
    assert rec.container_facing("br1", str(tmp_path))              # hypervisor bridge with a VM port
    assert rec.container_facing("docker0") and rec.container_facing("br-1a2b3c")
    assert not rec.container_facing("eth0", str(tmp_path))

    routes = {("route", "show", "default"): {"eth0"}, ("-6", "route", "show", "default"): set(),
              ("route", "get", "172.17.0.5"): {"docker0"}}
    monkeypatch.setattr(rec, "route_devices", lambda args: routes.get(tuple(args), set()))
    monkeypatch.setattr(rec, "warned", set())
    monkeypatch.delenv("EGRESS_TRUSTED_IFACES", raising=False)
    assert rec.load_trusted_ifaces({"172.17.0.5"}) == {"lo", "eth0"}  # Pi-hole in a Docker bridge
    assert "docker0" in capsys.readouterr().err
    monkeypatch.setenv("EGRESS_TRUSTED_IFACES", "docker0")
    assert rec.load_trusted_ifaces({"172.17.0.5"}) == {"lo", "eth0", "docker0"}
