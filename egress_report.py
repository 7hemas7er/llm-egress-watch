#!/usr/bin/env python3
"""egress_report.py - who went where on the internet, from the log of egress_recorder.py.

  egress-report                      watched processes (watched.json), last 24 hours
  egress-report --days 7             longer period
  egress-report --all                also processes that are not watched (browsers, apt, ...)
  egress-report --destinations       destinations with a counter, grouped by category
  egress-report --check [--quiet]    for cron or monitoring: one line, exit 1 if the recorder is down or
                                     a watched process reached an unexpected destination not alerted before
  egress-report --html FILE          self-contained HTML page (default: last 7 days)
  egress-report --json FILE          the same data as JSON

An unexpected destination alerts once: it is stored in the state file and from then on the report
shows it as "already alerted". If it is legitimate, add it to "allow" in watched.json; to get an
alert again, remove its line from the state file. --dry-run never marks anything as alerted.
Command lines are never printed: they are not in the log.
"""
import argparse
import glob
import ipaddress
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
CONFIG_PATHS = [os.environ.get("EGRESS_CONFIG", ""), "/etc/llm-egress-watch/watched.json",
                os.path.expanduser("~/.config/llm-egress-watch/watched.json")]
EXAMPLE_CONFIG = os.path.join(HERE, "config", "watched.example.json")
CATEGORIES = os.path.join(HERE, "config", "categories.json")
LOCAL_CATEGORIES = ["/etc/llm-egress-watch/categories.local.json",
                    os.path.expanduser("~/.config/llm-egress-watch/categories.local.json")]
TEMPLATE = os.path.join(HERE, "report.html")
DEFAULT_LOG_DIR = os.environ.get("EGRESS_LOG_DIR", "/var/log/llm-egress-watch")
DEFAULT_STATE = os.environ.get("EGRESS_STATE", os.path.join(
    os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state"), "llm-egress-watch", "alerted.json"))
FIELDS = ("unit", "container", "image", "exe", "cwd", "script", "process", "comm")
INHERITED = ("script", "process")   # also matched against the parents of the process
UNEXPECTED, WATCH, EXPECTED, UNWATCHED = "unexpected", "watch", "expected", "unwatched"
SERVICE = "llm-egress-watch"


# --- configuration --------------------------------------------------------------------------------
def config_path(explicit=None):
    for p in [explicit] + CONFIG_PATHS:
        if p and os.path.exists(p):
            return p
    return EXAMPLE_CONFIG


def load_watched(path):
    with open(path) as f:
        entries = json.load(f)["watched"]
    names = [e["name"] for e in entries]
    dup = sorted({n for n in names if names.count(n) > 1})
    if dup:
        raise SystemExit(f"{path}: duplicate names {', '.join(dup)}: each entry needs its own name")
    for e in entries:
        e["_re"] = {k: re.compile(x) for k, x in e["match"].items()}
        for k in e["_re"]:
            if k not in FIELDS:
                raise SystemExit(f"{path}: unknown field {k!r} in entry {e['name']!r} (allowed: {', '.join(FIELDS)})")
    return entries


def field_matches(r, k, rx):
    if rx.search(r.get(k) or ""):
        return True
    return k in INHERITED and any(rx.search(p.get(k) or "") for p in r.get("parents", []))


def entry_for(r, entries):
    """First entry whose patterns all match. script and process also match any parent, so a tool an
    agent spawns (curl, a shell) is judged as the agent."""
    for e in entries:
        if all(field_matches(r, k, x) for k, x in e["_re"].items()):
            return e
    return None


def allowed(entry, name, ip):
    """True if `name` (or `ip`) is in the entry's allow list. Domains match themselves and subdomains."""
    for a in entry.get("allow", []):
        if "/" in a or re.fullmatch(r"[0-9a-f.:]+", a):
            try:
                if ipaddress.ip_address(ip) in ipaddress.ip_network(a, strict=False):
                    return True
            except ValueError:
                pass
        elif name and (name == a or name.endswith("." + a)):
            return True
    return False


def load_categories(base=CATEGORIES, local=LOCAL_CATEGORIES):
    """Returns (categories, domain -> id, tld -> id). Local files add domains to existing ids."""
    with open(base) as f:
        cats = json.load(f)["categories"]
    by_id = {c["id"]: c for c in cats}
    for p in local:
        try:
            with open(p) as f:
                for c in json.load(f).get("categories", []):
                    if c.get("id") in by_id:
                        by_id[c["id"]].setdefault("domains", []).extend(c.get("domains", []))
                        by_id[c["id"]].setdefault("tld", []).extend(c.get("tld", []))
        except (OSError, ValueError):
            pass
    domains, tlds = {}, {}
    for c in cats:
        for d in c.get("domains", []):
            domains.setdefault(d.lower().strip("."), c["id"])
        for t in c.get("tld", []):
            tlds.setdefault(t.lower().strip("."), c["id"])
    return cats, domains, tlds


def category(dest, unnamed, domains, tlds):
    """Category of a destination: the longest matching domain, then the top-level suffix."""
    if unnamed:
        return "unnamed"
    parts = dest.lower().strip(".").split(".")
    for i in range(len(parts)):
        c = domains.get(".".join(parts[i:]))
        if c:
            return c
    return tlds.get(parts[-1], "other")


# --- log ------------------------------------------------------------------------------------------
def read_log(log_dir, days):
    since = time.time() - days * 86400
    rows = []
    try:
        files = sorted(glob.glob(os.path.join(log_dir, "*.jsonl")))
        if not files and not os.access(log_dir, os.R_OK | os.X_OK) and os.path.isdir(log_dir):
            raise PermissionError(log_dir)
        for p in files:
            if os.path.getmtime(p) < since:
                continue
            with open(p) as f:
                for line in f:
                    try:
                        r = json.loads(line)
                        if time.mktime(time.strptime(r["t"], "%Y-%m-%dT%H:%M:%S")) >= since:
                            rows.append(r)
                    except (ValueError, KeyError):
                        continue
    except PermissionError:
        raise SystemExit(f"cannot read {log_dir}: add yourself to the group that owns it (default adm) or use sudo")
    # A name seen for the same address elsewhere (another line, the recorder's DNS map) is shown, but as
    # "name_inferred": it may have been resolved by another process or long after, so verdicts ignore it.
    names = {r["ip"]: r["name"] for r in rows if r.get("name")}
    try:
        with open(os.path.join(log_dir, "dns-names.json")) as f:
            for ip, v in json.load(f).items():
                names.setdefault(ip, v[0])
    except (OSError, ValueError):
        pass
    for r in rows:
        if not r.get("name") and r["ip"] in names:
            r["name_inferred"] = names[r["ip"]]
    return rows


def short_who(r):
    unit = r.get("unit") or ""
    return (r.get("container") or os.path.basename(r.get("script") or "")
            or (unit if unit and not unit.endswith(".scope") else None)
            or r.get("process") or r.get("comm") or "?")


def judge(r, entries):
    """(who, verdict, entry) of a log line; entry is None for processes that are not watched."""
    e = entry_for(r, entries)
    if not e:
        return short_who(r), UNWATCHED, None
    if e.get("watch"):
        return e["name"], WATCH, e
    if allowed(e, r.get("name"), r["ip"]):
        return e["name"], EXPECTED, e
    return e["name"], UNEXPECTED, e


def group(rows, entries, everything):
    groups = {}
    for r in rows:
        who, verdict, e = judge(r, entries)
        if not e and not everything:
            continue
        dest = r.get("name") or r.get("name_inferred") or r["ip"]
        g = groups.setdefault((who, dest, verdict), {"n": 0, "first": r["t"], "last": r["t"], "ports": set(), "ips": set(),
                                                     "inferred": False, "gone": False})
        g["inferred"] = g["inferred"] or bool(r.get("name_inferred"))
        g["gone"] = g["gone"] or bool(r.get("gone"))
        g["n"] += 1 + r.get("skipped", 0)
        g["last"] = max(g["last"], r["t"])
        g["first"] = min(g["first"], r["t"])
        g["ports"].add(f"{r['proto']}/{r['port']}")
        g["ips"].add(r["ip"])
    return groups


def recorder_status(log_dir):
    """(problem or None, status dict)."""
    p = os.path.join(log_dir, "status.json")
    try:
        age = time.time() - os.path.getmtime(p)
        with open(p) as f:
            s = json.load(f)
    except PermissionError:
        return f"cannot read {p}: add yourself to the group that owns it (default adm)", {}
    except (OSError, ValueError):
        return f"no status.json in {log_dir}: systemctl status {SERVICE}", {}
    if s.get("stopped"):
        return f"recorder stopped at {s['stopped']}: systemctl status {SERVICE}", s
    if age > 180:
        return f"recorder silent for {int(age)}s: systemctl status {SERVICE}", s
    if not s.get("probe_alive"):
        return f"the bpftrace probe is not running: journalctl -u {SERVICE} -n 30", s
    if not s.get("dns_alive"):
        return f"the DNS listener (tcpdump) is not running: journalctl -u {SERVICE} -n 30", s
    return None, s


def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def write_private(path, text):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


# --- commands -------------------------------------------------------------------------------------
def check(entries, a):
    problem, _ = recorder_status(a.log_dir)
    if problem:
        print(problem)
        return 1
    groups = group(read_log(a.log_dir, 1.1), entries, False)
    state = load_state(a.state)
    new = [(f"{who} -> {dest}", g) for (who, dest, verdict), g in sorted(groups.items())
           if verdict == UNEXPECTED and f"{who} -> {dest}" not in state]
    if not new:
        if not a.quiet:
            n = sum(g["n"] for (_, _, v), g in groups.items() if v == EXPECTED)
            print(f"recorder running, no new unexpected destination ({n} expected connections in 24 h)")
        return 0
    if not a.dry_run:
        for k, g in new:
            state[k] = {"first": g["first"], "ips": sorted(g["ips"])[:5], "ports": sorted(g["ports"])}
        write_private(a.state, json.dumps(state, indent=1, ensure_ascii=False))
    text = "; ".join(f"{k} ({','.join(sorted(g['ports']))}, {g['n']}x)" for k, g in new[:8])
    if len(new) > 8:
        text += f"; and {len(new) - 8} more"
    print(f"{len(new)} unexpected internet destination(s): {text}. Details: egress-report --days 2")
    return 1


def build_data(entries, a, days):
    rows_log = read_log(a.log_dir, days)
    groups = group(rows_log, entries, True)
    state = load_state(a.state)
    cats, domains, tlds = load_categories()
    rows = []
    for (who, dest, verdict), g in groups.items():
        unnamed = dest in g["ips"]
        rows.append({"who": who, "dest": dest, "verdict": verdict, "n": g["n"], "ports": sorted(g["ports"]),
                     "first": g["first"], "last": g["last"], "alerted": f"{who} -> {dest}" in state,
                     "unnamed": unnamed, "inferred": g["inferred"], "gone": g["gone"],
                     "cat": category(dest, unnamed, domains, tlds)})
    rows.sort(key=lambda r: (r["who"], -r["n"]))
    keys = {UNEXPECTED: "unexpected", WATCH: "watch", EXPECTED: "expected", UNWATCHED: "other"}
    per_day = {}
    for i in range(int(days) - 1, -1, -1):
        day = time.strftime("%Y-%m-%d", time.localtime(time.time() - i * 86400))
        per_day[day] = {"day": day, "unexpected": 0, "watch": 0, "expected": 0, "other": 0}
    for r in rows_log:
        d = per_day.get(r["t"][:10])
        if d:
            d[keys[judge(r, entries)[1]]] += 1 + r.get("skipped", 0)
    problem, s = recorder_status(a.log_dir)
    rec = {"alive": problem is None, "reason": problem or "",
           "first_record": min((r["t"] for r in rows_log), default="")}
    if s.get("started"):
        rec.update(since=time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(s["started"])),
                   connections=s.get("connections", 0), internet=s.get("internet", 0))
    return {"generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "days": days, "recorder": rec,
            "per_day": list(per_day.values()),
            "categories": [{"id": c["id"], "name": c["name"], "attention": bool(c.get("attention"))} for c in cats],
            "watched": [{"name": e["name"], "allow": e.get("allow", []), "watch": bool(e.get("watch")),
                         "note": e.get("note", "")} for e in entries],
            "rows": rows}


def safe_json(data):
    """JSON that can sit inside <script type="application/json">: no '<', '>' or '&' left raw."""
    return (json.dumps(data, ensure_ascii=False).replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def render_html(data, template=TEMPLATE):
    with open(template) as f:
        page = f.read()
    if page.count("__EGRESS_DATA__") != 1:
        raise SystemExit(f"{template}: placeholder __EGRESS_DATA__ missing or repeated")
    return page.replace("__EGRESS_DATA__", safe_json(data))


def destinations(entries, a):
    cats, domains, tlds = load_categories()
    groups = group(read_log(a.log_dir, a.days), entries, a.all)
    dests = {}
    for (who, d, verdict), g in groups.items():
        x = dests.setdefault(d, {"n": 0, "who": set(), "last": "", "unnamed": d in g["ips"], "bad": False})
        x["n"] += g["n"]
        x["who"].add(who)
        x["last"] = max(x["last"], g["last"])
        x["bad"] = x["bad"] or verdict == UNEXPECTED
    by_cat = {}
    for d, x in dests.items():
        by_cat.setdefault(category(d, x["unnamed"], domains, tlds), []).append((d, x))
    print(f"Destinations of {'the whole host' if a.all else 'watched processes'}, last {a.days:g} day(s): "
          f"{len(dests)} destinations, {sum(x['n'] for x in dests.values())} connections")
    for c in sorted(cats, key=lambda c: not c.get("attention")):
        rows = by_cat.get(c["id"])
        if not rows:
            continue
        print(f"\n{c['name']}{' [attention]' if c.get('attention') else ''}: "
              f"{len(rows)} destination(s), {sum(x['n'] for _, x in rows)} connections")
        for d, x in sorted(rows, key=lambda r: -r[1]["n"]):
            who = ", ".join(sorted(x["who"]))
            print(f"  {x['n']:>6}  {d[:46]:<46} {x['last'][5:16]}  {who[:60]}{'  UNEXPECTED' if x['bad'] else ''}")


def table(entries, a):
    problem, _ = recorder_status(a.log_dir)
    print(f"Recorder: {'STOPPED, ' + problem if problem else 'running'}")
    groups = group(read_log(a.log_dir, a.days), entries, a.all)
    state = load_state(a.state)
    if not groups:
        print(f"No connection to the internet by watched processes in the last {a.days:g} day(s).")
        return
    order = {UNEXPECTED: 0, WATCH: 1, EXPECTED: 2, UNWATCHED: 3}
    print(f"{'who':<24} {'destination':<44} {'ports':<16} {'n':>5}  {'first':<11} {'last':<11} verdict")
    for (who, dest, verdict), g in sorted(groups.items(), key=lambda x: (order[x[0][2]], x[0][0], -x[1]["n"])):
        note = verdict + (" (already alerted)" if verdict == UNEXPECTED and f"{who} -> {dest}" in state else "")
        note += " [name inferred]" if g["inferred"] else ""
        note += " [exited before attribution]" if g["gone"] else ""
        print(f"{who[:24]:<24} {dest[:44]:<44} {','.join(sorted(g['ports']))[:16]:<16} {g['n']:>5}  "
              f"{g['first'][5:16]:<11} {g['last'][5:16]:<11} {note}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("\n", 2)[2])
    ap.add_argument("--days", type=float, help="period to look at (default 1, or 7 for --html/--json)")
    ap.add_argument("--all", action="store_true", help="include processes that are not watched")
    ap.add_argument("--destinations", action="store_true", help="destinations with a counter, by category")
    ap.add_argument("--check", action="store_true", help="one line for cron; exit 1 on problems")
    ap.add_argument("--quiet", action="store_true", help="with --check: print nothing when all is well")
    ap.add_argument("--dry-run", action="store_true", help="with --check: do not mark destinations as alerted")
    ap.add_argument("--html", metavar="FILE", help="write a self-contained HTML page")
    ap.add_argument("--json", metavar="FILE", help="write the page data as JSON")
    ap.add_argument("--config", metavar="FILE", help="watched.json (default: /etc/llm-egress-watch/watched.json)")
    ap.add_argument("--log-dir", default=DEFAULT_LOG_DIR, help=f"recorder log directory (default {DEFAULT_LOG_DIR})")
    ap.add_argument("--state", default=DEFAULT_STATE, help="file of already alerted destinations")
    a = ap.parse_args(argv)
    path = config_path(a.config)
    if path == EXAMPLE_CONFIG and not a.check:
        print(f"note: no watched.json found, using {path}", file=sys.stderr)
    entries = load_watched(path)
    if a.check:
        return check(entries, a)
    if a.html or a.json:
        data = build_data(entries, a, a.days or 7)
        if a.json:
            write_private(a.json, json.dumps(data, ensure_ascii=False))
        if a.html:
            write_private(a.html, render_html(data))
        return 0
    a.days = a.days or 1
    if a.destinations:
        destinations(entries, a)
    else:
        table(entries, a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
