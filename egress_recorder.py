#!/usr/bin/env python3
"""egress_recorder.py - record every connection to the internet made by any process on this host.

Model weights do not open sockets. The program that runs them (Ollama, vLLM, llama.cpp, ComfyUI...)
and the tools an agent is allowed to call do. Both paths end in a connect(), and this recorder logs
every one of them together with who made it.

How it works:
  - bpftrace (connect.bt) prints one line per TCP and UDP connect, with pid and cgroup;
  - tcpdump listens to DNS answers, to put a name on addresses (ip -> name that was asked for);
  - this script drops private networks, attributes the connection (systemd unit, container,
    executable, script path) and appends one JSON line to <log dir>/YYYY-MM-DD.jsonl.
It blocks nothing and judges nothing: egress_report.py does that, with your watched.json.

Runs as root (BPF, packet capture, /proc of other users). The log directory is owned by root and
readable by one group (default: adm), so the report can run as a normal user in that group.
Of a process command line it keeps only program paths, never other arguments: they can hold secrets.

Environment:
  EGRESS_LOG_DIR         default /var/log/llm-egress-watch
  EGRESS_GROUP           group allowed to read the logs, default adm ("" = root only)
  EGRESS_RETENTION_DAYS  default 90
  EGRESS_INTERNAL_NETS   extra comma-separated CIDRs to treat as non-internet (e.g. your public IPv6 LAN)
  EGRESS_PROBE           path of the bpftrace program, default connect.bt next to this file
  EGRESS_RESOLVERS       extra comma-separated DNS servers to trust, besides those in /etc/resolv.conf
                         and /run/systemd/resolve/resolv.conf
  EGRESS_TRUSTED_IFACES  extra comma-separated interfaces where DNS answers are trusted, besides lo,
                         the interfaces of the default routes and those that lead to the resolvers

DNS answers are trusted only when all of this holds: the capture says on which interface the packet
was seen (LINUX_SLL2), the interface is on the trusted list (never a container bridge or veth, never
an unknown one), the packet is incoming and addressed to this host, and it comes from a configured
resolver or from loopback (the local stub). A container can forge packets on its own interface
(Docker grants CAP_NET_RAW by default) and, since masquerading rewrites only its own subnet, can even
send them out of the uplink with the resolver's address as source: those leave as outgoing packets.
Answers are not matched to the queries that asked for them, so someone who can inject packets on the
LAN from outside this host can still forge names. Connections to port 53 are recorded like any other,
except those to the configured resolvers: a process talking to a DNS server of its choice is news.

Limits: a UDP sendto() without connect() is not seen; a UDP connect() states an intention, it does
not prove a packet left (curl and browsers do it towards :443 just to pick an address); a name
resolved through encrypted DNS inside the process shows up as an address without a name. Names are
host-wide, not per process: a line takes the newest answer for its address seen up to NAME_WAIT after
the connect, so on a shared (CDN) address another process resolving a different site in those
seconds can still lend it the wrong name. Attribution beyond the cgroup (process, script, parents) is read from
/proc right after the event: a process that exits at once keeps only its cgroup and thread name.
Root, or anything with CAP_NET_RAW or CAP_BPF on the host itself, can blind or fool the recorder.
"""
import grp
import ipaddress
import json
import os
import re
import signal
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.realpath(__file__))
PROBE = os.environ.get("EGRESS_PROBE", os.path.join(HERE, "connect.bt"))
LOG_DIR = os.environ.get("EGRESS_LOG_DIR", "/var/log/llm-egress-watch")
GROUP = os.environ.get("EGRESS_GROUP", "adm")
RETENTION_DAYS = int(os.environ.get("EGRESS_RETENTION_DAYS", "90"))
WINDOW = 60            # at most one line per minute for the same (who, destination) pair
NAME_WAIT = 2          # seconds a line waits for its DNS answer: bpftrace reports the connect before
                       # tcpdump hands over the answer that preceded it
MAX_NAMES = 50000

# Everything that is not the internet: loopback, LAN, CGNAT/tailnets, link-local, multicast, ULA.
NOT_INTERNET = [ipaddress.ip_network(r) for r in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/3", "::/127", "fc00::/7", "fe80::/10", "ff00::/8")]
NOT_INTERNET += [ipaddress.ip_network(r.strip(), strict=False)
                 for r in os.environ.get("EGRESS_INTERNAL_NETS", "").split(",") if r.strip()]

LOOPBACK = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")]
# Interfaces never trusted automatically, even when a route says so: container and VM plumbing.
VIRTUAL_IFACES = re.compile(r"^(docker|br-|veth|virbr|vnet|cni|flannel|podman|cali|lxc|lxd|tap|kube|vxlan|weave|cilium)")
VIRTUAL_PORTS = re.compile(r"^(veth|tap|vnet|vif)")

lock = threading.Lock()
resolvers = set()      # DNS servers this host is configured to use
trusted_ifaces = {"lo"}  # interfaces where DNS answers may arrive
ifnames = {}           # interface index -> name
pending = []           # (due time, record, when its name was resolved) waiting for NAME_WAIT before being written
names = {}             # ip -> (name asked to DNS, when)
seen = {}              # key -> [last written, skipped]
cgroup_paths = {}      # cgroup id (inode) -> path
containers = {}        # container id -> (name, image)
counters = {"connections": 0, "internet": 0, "written": 0, "dns": 0, "dns_rejected": 0, "started": time.time()}
stop = threading.Event()


def is_internal(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return any(a in r for r in NOT_INTERNET if r.version == a.version)


def normalize(ip):
    try:
        a = ipaddress.ip_address(ip)
        return str(a.ipv4_mapped) if a.version == 6 and a.ipv4_mapped else str(a)
    except ValueError:
        return ip


def load_resolvers():
    found = set()
    for path in ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"):
        try:
            with open(path) as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        found.add(normalize(parts[1].split("%")[0]))
        except OSError:
            pass
    found |= {normalize(x.strip()) for x in os.environ.get("EGRESS_RESOLVERS", "").split(",") if x.strip()}
    return found


def route_devices(args):
    try:
        out = subprocess.run(["ip", "-o"] + args, capture_output=True, text=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    return set(re.findall(r"\bdev (\S+)", out))


def container_facing(name, sysfs="/sys/class/net"):
    """True for container or VM interfaces, and for bridges with a veth/tap/vnet port (a Pi-hole in a
    Docker bridge, a hypervisor uplink bridge): whoever sits on those ports can forge answers."""
    if VIRTUAL_IFACES.match(name):
        return True
    try:
        return any(VIRTUAL_PORTS.match(port) for port in os.listdir(os.path.join(sysfs, name, "brif")))
    except OSError:
        return False


warned = set()


def load_trusted_ifaces(servers):
    """lo, plus the interfaces of the default routes and of the routes to the resolvers, minus the
    container-facing ones; EGRESS_TRUSTED_IFACES adds interfaces on purpose, container-facing or not."""
    found = {"lo"}
    auto = route_devices(["route", "show", "default"]) | route_devices(["-6", "route", "show", "default"])
    for ip in servers:
        if not ip.startswith("127.") and ip != "::1":
            auto |= route_devices(["route", "get", ip])
    explicit = {x.strip() for x in os.environ.get("EGRESS_TRUSTED_IFACES", "").split(",") if x.strip()}
    for name in sorted(auto - explicit):
        if container_facing(name):
            if name not in warned:
                warned.add(name)
                print(f"not trusting DNS answers on {name}: it faces containers or VMs. If your resolver "
                      f"really lives there, set EGRESS_TRUSTED_IFACES={name}", file=sys.stderr, flush=True)
        else:
            found.add(name)
    return found | explicit


def trusted_dns_source(ip):
    if ip in resolvers:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in LOOPBACK if n.version == a.version)


def ifname(index):
    if index not in ifnames:
        ifnames.clear()
        for n in os.listdir("/sys/class/net"):
            try:
                with open(f"/sys/class/net/{n}/ifindex") as f:
                    ifnames[int(f.read())] = n
            except (OSError, ValueError):
                pass
    return ifnames.get(index, "")


def is_v4_mapped(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.version == 6 and a.ipv4_mapped is not None
    except ValueError:
        return False


# --- attribution ----------------------------------------------------------------------------------
def cgroup_path(cgid, pid):
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            p = f.read().strip().split("::", 1)[-1]
        cgroup_paths[cgid] = p
        return p
    except OSError:
        pass
    if cgid in cgroup_paths:
        return cgroup_paths[cgid]
    # the process is already gone: the cgroup id is the inode of its directory
    for root, dirs, _ in os.walk("/sys/fs/cgroup"):
        for d in dirs:
            p = os.path.join(root, d)
            try:
                cgroup_paths[os.stat(p).st_ino] = p[len("/sys/fs/cgroup"):]
            except OSError:
                pass
    return cgroup_paths.get(cgid, "")


def container(cid):
    if cid not in containers:
        name = image = ""
        try:
            with open(f"/var/lib/docker/containers/{cid}/config.v2.json") as f:
                c = json.load(f)
            name = c.get("Name", "").lstrip("/")
            image = c.get("Config", {}).get("Image", "")
        except (OSError, ValueError):
            pass
        if not name:
            return cid[:12], ""      # not cached: try again next time (Podman: id only)
        containers[cid] = (name, image)
    return containers[cid]


RE_CONTAINER = re.compile(r"(?:docker|libpod)-([0-9a-f]{64})\.scope")
RE_SCRIPT = re.compile(r"^[\w./@+-]+\.(?:py|js|mjs|sh)$")


def program_paths(argv):
    """Only program paths from a command line, never other arguments: the script (.py .js .sh) or,
    when the second argument is an absolute path without extension, that one (bin/vllm of a venv)."""
    scripts = [a for a in argv[:6] if RE_SCRIPT.match(a)]
    if not scripts and len(argv) > 1 and re.fullmatch(r"/[\w./@+-]+", argv[1]):
        scripts = [argv[1]]
    return scripts[0] if scripts else None


def stat_of(pid):
    """(process name, parent pid) from /proc/<pid>/stat; the name may contain spaces and parentheses."""
    with open(f"/proc/{pid}/stat") as f:
        s = f.read()
    end = s.rfind(")")
    return s[s.find("(") + 1:end], int(s[end + 2:].split()[1])


def parents(pid, depth=5):
    """Process name and script of the ancestors, nearest first: a tool an agent runs (curl, a shell)
    is attributed to the agent too. Stops at pid 1 and at systemd user managers."""
    out = []
    try:
        _, ppid = stat_of(pid)
        while ppid > 1 and len(out) < depth:
            name, next_ppid = stat_of(ppid)
            if name == "systemd":
                break
            p = {"process": name}
            try:
                with open(f"/proc/{ppid}/cmdline", "rb") as f:
                    script = program_paths(f.read().decode("utf-8", "replace").split("\0"))
                if script:
                    p["script"] = script
            except OSError:
                pass
            out.append(p)
            ppid = next_ppid
    except (OSError, ValueError, IndexError):
        pass
    return out


def who(pid, cgid):
    r = {}
    cg = cgroup_path(cgid, pid)
    r["cgroup"] = cg
    m = RE_CONTAINER.search(cg)
    if m:
        r["container"], r["image"] = container(m.group(1))
    else:
        parts = [p for p in cg.split("/") if p]
        r["unit"] = parts[-1] if parts else ""
    for key, path in (("exe", "exe"), ("cwd", "cwd")):
        try:
            r[key] = os.readlink(f"/proc/{pid}/{path}")
        except OSError:
            pass
    try:
        with open(f"/proc/{pid}/comm") as f:
            r["process"] = f.read().strip()        # process name; "comm" is the thread's
    except OSError:
        r["gone"] = True                           # exited before attribution: only cgroup and comm
    ps = parents(pid)
    if ps:
        r["parents"] = ps
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            script = program_paths(f.read().decode("utf-8", "replace").split("\0"))
        if script:
            r["script"] = script
    except OSError:
        pass
    return r


# --- writing --------------------------------------------------------------------------------------
# Files are opened relative to a descriptor of the log directory, with O_NOFOLLOW, and owner and
# mode are set on the descriptor, never on a path: a symlink planted there is never followed.
dir_fd = None
gid = -1


def open_log_dir():
    global dir_fd, gid
    if GROUP:
        try:
            gid = grp.getgrnam(GROUP).gr_gid
        except KeyError:
            print(f"group {GROUP!r} not found: logs readable by root only", file=sys.stderr, flush=True)
    os.makedirs(LOG_DIR, mode=0o750, exist_ok=True)
    dir_fd = os.open(LOG_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    os.fchown(dir_fd, 0, gid)
    os.fchmod(dir_fd, 0o750 if gid >= 0 else 0o700)
    regroup_existing(dir_fd, gid)


def regroup_existing(fd, gid):
    """Gives the log group back to the files already in the directory. systemd's LogsDirectory= chowns the
    whole tree to the service's user and group (root:root) at every start, and append() regroups only the
    file it writes: the logs of earlier days stayed unreadable to the report until they aged out."""
    if gid < 0:
        return 0
    n = 0
    for e in os.scandir(fd):
        if e.is_file(follow_symlinks=False) and e.name.endswith((".jsonl", ".json")):
            os.chown(e.name, -1, gid, dir_fd=fd, follow_symlinks=False)
            os.chmod(e.name, 0o640, dir_fd=fd, follow_symlinks=False)
            n += 1
    return n


def open_file(name, flags):
    fd = os.open(name, flags | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    os.fchown(fd, 0, gid)
    os.fchmod(fd, 0o640 if gid >= 0 else 0o600)
    return fd


def write_whole(name, data):
    """Atomic write: temporary file and rename, both inside the log directory."""
    try:
        os.unlink(name + ".tmp", dir_fd=dir_fd)
    except OSError:
        pass
    with os.fdopen(open_file(name + ".tmp", os.O_WRONLY | os.O_EXCL), "w") as f:
        json.dump(data, f)
    os.replace(name + ".tmp", name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)


def append(record):
    name = time.strftime("%Y-%m-%d") + ".jsonl"
    with os.fdopen(open_file(name, os.O_WRONLY | os.O_APPEND), "a") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def defer(record):
    """Called by event() with `lock` already held. Remembers how fresh the name it got was: bpftrace
    reports the connect before tcpdump hands over the answer that preceded it, so the name event()
    found may be left over from an earlier lookup of the same address by someone else."""
    n = names.get(record["ip"])
    pending.append((time.time() + NAME_WAIT, record, n[1] if n and "name" in record else 0))


def flush(everything=False):
    """Writes the lines whose wait is over, with the DNS name if it arrived in the meantime."""
    now = time.time()
    with lock:
        due = [(r, nt) for t, r, nt in pending if everything or t <= now]
        pending[:] = [(t, r, nt) for t, r, nt in pending if not (everything or t <= now)]
        for r, nt in due:
            # An answer that arrived during the wait is the one this connect asked for. Without this,
            # on a shared CDN address the line kept the name of the last site anyone had resolved there
            # (a scheduled job got blamed for a site a news reader had looked up minutes before)
            n = names.get(r["ip"])
            if n and ("name" not in r or n[1] > nt):
                r["name"] = n[0]
        due = [r for r, _ in due]
    for r in due:
        try:
            append(r)
        except OSError as e:
            print("write:", repr(e), file=sys.stderr, flush=True)


def flusher():
    while not stop.wait(0.5):
        flush()


def event(proto, pid, cgid, uid, ip, port, comm, write=defer):
    counters["connections"] += 1
    if is_internal(ip):
        return None
    # v4-mapped UDP connects are reported a second time through the IPv4 path: keep that one
    if proto == "udp" and is_v4_mapped(ip):
        return None
    ip = normalize(ip)
    # DNS to the configured resolvers only. Ports 0 and 65535, which getaddrinfo uses to sort addresses,
    # are recorded too: a connected UDP socket can send to port 0, so skipping them would be a blind spot
    if port == 53 and ip in resolvers:
        return None
    counters["internet"] += 1
    r = {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "proto": proto, "ip": ip, "port": port,
         "pid": pid, "uid": uid, "comm": comm}
    r.update(who(pid, cgid))
    with lock:
        n = names.get(ip)
        if n:
            r["name"] = n[0]
        key = (r.get("container") or r.get("unit"), comm, r.get("script"), proto, ip, port)
        now = time.time()
        s = seen.get(key)
        if s and now - s[0] < WINDOW:
            s[1] += 1
            return None
        if s and s[1]:
            r["skipped"] = s[1]      # identical connections not written since the previous line
        seen[key] = [now, 0]
        write(r)
        counters["written"] += 1
    return r


def read_probe():
    """Keeps bpftrace alive: if it dies it is restarted, and status.json says so."""
    while not stop.is_set():
        p = subprocess.Popen(["bpftrace", "-B", "line", PROBE], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, errors="replace")
        counters["probe_pid"] = p.pid
        for line in p.stdout:
            c = line.rstrip("\n").split(" ", 6)
            if len(c) < 7 or c[0] not in ("T", "U"):
                if line.strip() and not line.startswith("Attaching"):
                    print("probe:", line.strip(), file=sys.stderr, flush=True)
                continue
            try:
                event("tcp" if c[0] == "T" else "udp", int(c[1]), int(c[2]), int(c[3]), c[4], int(c[5]), c[6])
            except Exception as e:                      # one bad line must not stop the recorder
                print("event:", repr(e), line.strip(), file=sys.stderr, flush=True)
        p.wait()
        counters["probe_restarts"] = counters.get("probe_restarts", 0) + 1
        stop.wait(5)


# --- DNS: ip -> name that was asked for ------------------------------------------------------------
def skip_name(d, i):
    while i < len(d):
        n = d[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += 1 + n
    return i


def read_name(d, i):
    parts, jumps = [], 0
    while i < len(d) and jumps < 10:
        n = d[i]
        if n == 0:
            break
        if n & 0xC0 == 0xC0:
            i = ((n & 0x3F) << 8) | d[i + 1]
            jumps += 1
            continue
        parts.append(d[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    return ".".join(parts).lower()


def dns_answer(d):
    """Returns [(ip, name)] from a DNS response packet (UDP payload); stores them in `names`."""
    out = []
    if len(d) < 12:
        return out
    _, flags, nq, na = struct.unpack("!HHHH", d[:8])
    if not flags & 0x8000 or nq < 1 or na < 1:
        return out
    asked = read_name(d, 12)
    if not re.fullmatch(r"[a-z0-9._-]{1,253}", asked):
        return out
    i = 12
    for _ in range(nq):
        i = skip_name(d, i) + 4
    now = time.time()
    for _ in range(na):
        i = skip_name(d, i)
        if i + 10 > len(d):
            break
        rtype, _, _, length = struct.unpack("!HHIH", d[i:i + 10])
        i += 10
        data = d[i:i + length]
        i += length
        if (rtype == 1 and length == 4) or (rtype == 28 and length == 16):
            ip = str(ipaddress.ip_address(data))
            with lock:
                if len(names) >= MAX_NAMES:
                    for k in sorted(names, key=lambda k: names[k][1])[:MAX_NAMES // 5]:
                        del names[k]
                names[ip] = (asked, now)
            counters["dns"] += 1
            out.append((ip, asked))
    return out


def dns_packet(pkt, linktype):
    """One captured packet (LINUX_SLL2). Fails closed: no interface information, an interface that is
    not trusted, a packet that is not incoming to this host, or a source that is not a configured
    resolver or loopback all mean "ignore". Returns what dns_answer() returned."""
    if linktype != 276 or len(pkt) < 21:
        counters["dns_rejected"] = counters.get("dns_rejected", 0) + 1
        return []
    if pkt[10] != 0:                     # PACKET_HOST only; on lo every packet also shows up outgoing
        return []
    if ifname(struct.unpack("!I", pkt[4:8])[0]) not in trusted_ifaces:
        counters["dns_rejected"] = counters.get("dns_rejected", 0) + 1
        return []
    ipp = pkt[20:]
    v = ipp[0] >> 4
    if v == 4:
        src, udp = str(ipaddress.ip_address(ipp[12:16])), (ipp[0] & 0x0F) * 4
    elif v == 6:
        src, udp = str(ipaddress.ip_address(ipp[8:24])), 40
    else:
        return []
    if not trusted_dns_source(normalize(src)):
        counters["dns_rejected"] = counters.get("dns_rejected", 0) + 1
        return []
    return dns_answer(ipp[udp + 8:])


def read_dns():
    while not stop.is_set():
        p = subprocess.Popen(["tcpdump", "-y", "LINUX_SLL2", "-i", "any", "-U", "-n", "-s", "0", "-w", "-", "udp src port 53"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        counters["dns_pid"] = p.pid
        f = p.stdout
        try:
            head = f.read(24)
            if len(head) == 24:
                linktype = struct.unpack("<I", head[20:24])[0]
                if linktype != 276:
                    print(f"tcpdump gave link type {linktype}, not LINUX_SLL2: DNS names disabled", file=sys.stderr, flush=True)
                while linktype in (113, 276):                  # LINUX_SLL, LINUX_SLL2
                    h = f.read(16)
                    if len(h) < 16:
                        break
                    length = struct.unpack("<I", h[8:12])[0]
                    pkt = f.read(length)
                    if len(pkt) < length:
                        break
                    try:
                        dns_packet(pkt, linktype)
                    except Exception:
                        pass
        finally:
            p.kill()
            p.wait()
        counters["dns_restarts"] = counters.get("dns_restarts", 0) + 1
        stop.wait(5)


# --- housekeeping ---------------------------------------------------------------------------------
def status():
    s = dict(counters)
    s["t"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    s["dns_names"] = len(names)
    s["resolvers"] = sorted(resolvers)
    s["trusted_ifaces"] = sorted(trusted_ifaces)
    s["probe_alive"] = os.path.exists(f"/proc/{counters.get('probe_pid', 0)}")
    s["dns_alive"] = os.path.exists(f"/proc/{counters.get('dns_pid', 0)}")
    return s


def heartbeat():
    """Every 30 s writes status.json: it is what the report checks to know the recorder is alive."""
    last_sweep = last_resolvers = 0
    stop.wait(3)        # first status after probe and tcpdump started, or it would say "not running"
    while not stop.is_set():
        try:
            write_whole("status.json", status())
            # DNS names on disk: after a restart, answers already cached by the local resolver do not
            # cross the network again, and addresses would stay without a name
            with lock:
                copy = dict(names)
            write_whole("dns-names.json", copy)
        except OSError as e:
            print("heartbeat:", repr(e), file=sys.stderr, flush=True)
        now = time.time()
        if now - last_resolvers > 300:
            last_resolvers = now
            resolvers.clear()
            resolvers.update(load_resolvers())
            ifaces = load_trusted_ifaces(resolvers)
            trusted_ifaces.clear()
            trusted_ifaces.update(ifaces)
        if now - last_sweep > 3600:
            last_sweep = now
            with lock:
                for k in [k for k, v in seen.items() if now - v[0] > 3600 and not v[1]]:
                    del seen[k]
            for n in os.listdir(dir_fd):
                try:
                    st = os.stat(n, dir_fd=dir_fd, follow_symlinks=False)
                    if n.endswith(".jsonl") and now - st.st_mtime > RETENTION_DAYS * 86400:
                        os.unlink(n, dir_fd=dir_fd)
                except OSError:
                    pass
        stop.wait(30)


def main():
    if os.geteuid() != 0:
        sys.exit("egress_recorder.py needs root (BPF and packet capture)")
    open_log_dir()
    resolvers.update(load_resolvers())
    trusted_ifaces.update(load_trusted_ifaces(resolvers))
    try:
        fd = os.open("dns-names.json", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
        with os.fdopen(fd) as f:
            names.update({k: tuple(v) for k, v in json.load(f).items()})
    except (OSError, ValueError, AttributeError, TypeError):
        pass
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    for target in (read_probe, read_dns, heartbeat, flusher):
        threading.Thread(target=target, daemon=True).start()
    stop.wait()
    subprocess.run(["pkill", "-P", str(os.getpid())], check=False)
    flush(everything=True)
    try:
        with lock:
            copy = dict(names)
        write_whole("dns-names.json", copy)
        final = status()
        final.update(probe_alive=False, dns_alive=False, stopped=final["t"])   # the report says "stopped"
        write_whole("status.json", final)
    except OSError:
        pass


if __name__ == "__main__":
    main()
