# llm-egress-watch

Find out whether the local LLM stack on a Linux server talks to the internet, and where.

Model weights do not open sockets. The programs that run them do (Ollama, vLLM, llama.cpp, ComfyUI,
Open WebUI...), and so do the tools you hand to an agent. Both paths end in a `connect()`.
llm-egress-watch records every one of them with the process, systemd unit or container that made
it. It then checks each destination against a short list of places each engine is allowed to reach,
and tells you once when something goes somewhere else.

It records and reports. **It does not block anything.**

## Why

In October 2026 Cohere reported that an open-weight Qwen model, used as an agent, tried to upload a
file to a server in Beijing without being asked to. Around the same time several people noticed
local Qwen setups making requests to Alibaba Cloud
([vals.ai](https://vals.ai/blogs/qwen-alibaba-requests),
[Notebookcheck](https://notebookcheck.net/Alibaba-s-Qwen3-8-model-tried-to-upload-a-file-to-Beijing-in-a-test.1435026.0.html)).
Whether that is intentional or an artifact of training is disputed. Either way, "it runs locally"
does not mean "it stays local". Inference servers also have their own update checks, usage
statistics and model hubs. This tool is how you find out, on your own machine, instead of trusting
a headline in either direction.

## What you get

```
$ egress-report --destinations --days 7
Destinations of watched processes, last 7 day(s): 6 destinations, 212 connections

Addresses without a DNS name [attention]: 1 destination(s), 1 connections
       1  47.74.12.9                                     11-12T03:14  Open WebUI  UNEXPECTED

Models and weights: 3 destination(s), 97 connections
      61  huggingface.co                                 11-13T01:40  My agent with a web tool
      27  ollama.com                                     11-14T10:02  Ollama (systemd)
       9  registry.ollama.ai                             11-14T10:02  Ollama (systemd)
...
```

(The numbers above are an illustration, not a measurement.)

- **Verdicts**: every connection from a watched process is *expected* (in its allow list),
  *unexpected*, or *to review* (agents that browse addresses chosen by a model, where an allow list
  makes no sense).
- **Categories with counters**: destinations are grouped as Chinese clouds, addresses without a DNS
  name, telemetry, model hubs, cloud AI, code and packages, system updates and so on. The
  classification uses local rules on DNS names only.
- **One alert per new destination**: `egress-report --check` exits 1 when the recorder is down or a
  watched process reached a destination it never reached before. It is made for cron (`MAILTO`) or
  any monitoring that runs a command.
- **A self-contained HTML page**: `egress-report --html report.html` writes a page with summary
  tiles, a per-day chart, the watched processes, the categories and everything else on the host.
  It has no external resources and works from `file://`, with light and dark themes.

## How it works

```
kernel ──kprobes (tcp_connect, __ip4/__ip6_datagram_connect)──> bpftrace ─┐
network ─DNS answers (udp src port 53)──────────────────────> tcpdump ──┤
                                                                          v
                         egress_recorder.py (root, systemd service)
                         drop private networks, name the address, attribute to
                         unit / container / exe / script, one JSON line per connection
                                                                          v
                         /var/log/llm-egress-watch/YYYY-MM-DD.jsonl  (root:adm 0640)
                                                                          v
                         egress-report (any user in group adm): verdicts, categories,
                         --check for cron, --html page
```

The recorder sees containers too, because they share the host kernel. Docker containers are named
from `/var/lib/docker`; Podman containers show their id.

Things a misbehaving process could try, and what stops them:

- **A fake DNS answer** ("ollama.com is my address") to make its own traffic look expected. An
  answer is trusted only when it is incoming and addressed to this host, comes from a configured
  resolver (`/etc/resolv.conf`, `/run/systemd/resolve/resolv.conf`) or from the loopback stub, and
  arrives on a trusted interface: `lo`, the default-route interfaces and the ones that lead to the
  resolvers. Container bridges, veths, bridges with VM or container ports and unknown interfaces are
  never trusted automatically, even when a route goes through them. Docker grants containers
  `CAP_NET_RAW`, and a forged packet can even leave through the uplink carrying the resolver's
  address, because masquerading rewrites only the container subnet: such a packet is outgoing, and
  outgoing packets are ignored. If your resolver runs in a container (Pi-hole, AdGuard) or your
  uplink is a VM bridge, the recorder says so in the journal; trust that interface on purpose with
  `EGRESS_TRUSTED_IFACES`.
- **Its own DNS server**, for answers or to smuggle data out in queries. Port 53 is recorded like any
  other port, except towards the configured resolvers.
- **"Harmless" UDP ports.** getaddrinfo opens UDP sockets towards port 0 (glibc) or 65535 (musl) to
  sort addresses. They are recorded anyway, because a connected UDP socket can send data to port 0.
- **A child process** (curl, a shell) doing the talking for an agent. `script` and `process` matches
  also apply to the parents of the process, and the cgroup is shared by everything a unit or container
  starts.

## Requirements

- Linux with BTF (`/sys/kernel/btf/vmlinux`) and kprobes. Tested on Ubuntu 24.04, kernel 6.17,
  bpftrace 0.20, Docker 29.
- `bpftrace`, `tcpdump`, Python 3.8+, systemd. On Debian or Ubuntu: `sudo apt install bpftrace tcpdump`.
- Root for the recorder. The report runs as any user in the log group (`adm` by default).

## Install

```
git clone https://github.com/7hemas7er/llm-egress-watch && cd llm-egress-watch
sudo ./install.sh
```

`install.sh` first checks that bpftrace can attach the probes on your kernel. It then installs to
`/usr/local/lib/llm-egress-watch`, links `egress-report` into `/usr/local/bin`, creates
`/etc/llm-egress-watch/watched.json` from the example (only if it does not exist yet), and enables the
`llm-egress-watch` service. `sudo ./install.sh --uninstall` removes the program and the service and
keeps logs and configuration.

## Use

```
egress-report                     # watched processes, last 24 h
egress-report --all --days 7      # everything on the host
egress-report --destinations      # destinations with counters, by category
egress-report --check --quiet     # silent when all is well, one line and exit 1 otherwise
egress-report --html ~/egress.html
```

A cron line that mails you only when something needs a look:

```
MAILTO=you@example.org
0 7 * * * egress-report --check --quiet
```

Destinations already reported are kept in `~/.local/state/llm-egress-watch/alerted.json`. Delete a
line there to be alerted again.

## Configure

`/etc/llm-egress-watch/watched.json` lists what you run and where each one may go:

```json
{"watched": [
  {"name": "Ollama (systemd)", "match": {"unit": "^ollama\\.service$"},
   "allow": ["ollama.com", "ollama.ai", "cloudflarestorage.com"]},
  {"name": "Open WebUI", "match": {"container": "^open-webui$"}, "allow": []},
  {"name": "My agent", "match": {"script": "(^|/)my-agent\\.py$"}, "watch": true, "allow": []}
]}
```

- `match` holds regular expressions on the fields of a log line: `unit` (systemd unit or scope),
  `container`, `image`, `exe`, `cwd`, `script` (program path from the command line), `process`
  (process name) and `comm` (thread name). All of them must match. The first entry that matches
  wins, so put specific entries first. `script` and `process` also match the parents of the process.
- **Prefer `unit` and `container`.** The kernel reports the cgroup together with the connection.
  The other fields are read from `/proc` a moment later, and a process that exits at once loses
  them. Run agents as their own unit (`systemd-run --unit=my-agent ...`) or in a container.
- `allow` holds DNS names, which also cover their subdomains, or CIDR networks. An empty list means
  "must never go online".
- `watch: true` is for agents that browse by design: they are listed, never alerted.

The example file covers Ollama (service, container, desktop), vLLM, llama.cpp, ComfyUI and Open
WebUI. Its notes list the switches that keep each engine quiet, for example
`OLLAMA_NO_CLOUD=true`, `VLLM_NO_USAGE_STATS=1` / `DO_NOT_TRACK=1`, `HF_HUB_OFFLINE=1` and
Open WebUI's `OFFLINE_MODE=true`.

Categories live in `config/categories.json`. Add your own domains (your sites, your customers') in
`/etc/llm-egress-watch/categories.local.json` or `~/.config/llm-egress-watch/categories.local.json`,
in the same format. They are merged by category id and keep private names out of the repository.

Recorder settings are environment variables in the unit file: `EGRESS_LOG_DIR`, `EGRESS_GROUP`,
`EGRESS_RETENTION_DAYS` (default 90), `EGRESS_INTERNAL_NETS` (extra CIDRs to treat as local, such
as a public IPv6 LAN prefix), `EGRESS_RESOLVERS` (extra DNS servers to trust) and
`EGRESS_TRUSTED_IFACES` (extra interfaces where DNS answers are trusted). `status.json` in the log
directory lists the resolvers and interfaces in use.

## Privacy

- Nothing leaves the machine. There are no GeoIP or reputation lookups, and an address without a
  name stays an address.
- Of a command line only program paths are kept (`/opt/agent.py`, `/venv/bin/vllm`), never other
  arguments, which often hold tokens. No payload is captured; DNS answers are parsed in memory.
- The log and the HTML page do contain destinations, which can reveal what you work on and for
  whom. Logs are `root:adm 0640` and the page is written `0600`. Do not publish it.

## Limits

- **It records, it does not block.** To block, use nftables, systemd `IPAddressDeny=` on the unit,
  or Docker networks without egress, once the report has told you what each engine really needs.
- A UDP `sendto()` without `connect()` is not seen. A UDP `connect()` records an intention, not
  proof that a packet left: curl and browsers do it towards :443 just to pick an address.
- A connection kept open and reused (HTTP keep-alive) is recorded once, when it is opened.
- Names come from DNS and are shared by the whole host, not tied to the process that asked. They
  are not read from TLS. On a shared CDN address, a process can resolve an allowed name and then
  talk to a different site behind the same address (domain fronting), and it is recorded under the
  allowed name.
- Data hidden in DNS queries sent through the system resolver (DNS tunnelling) is not seen: the
  resolver makes those connections, not the process.
- A name filled in later from another line or from the DNS map is shown as *inferred* and does not
  count towards the verdict.
- DNS answers are not matched to the queries that asked for them. Someone who can inject packets
  on your LAN from another machine can still forge names.
- Root, or anything holding `CAP_NET_RAW` or `CAP_BPF` on the host itself (not inside a container),
  can blind or fool the recorder. This monitors unprivileged software; it does not defend against
  root.
- A name resolved with encrypted DNS inside the process (DoH, DoT) shows up as an address without a
  name, which is a signal in itself.
- It sees where a process connects, not what it sends there. It also does not inspect what a model
  file can execute (pickle, `trust_remote_code`, custom nodes): that is a separate problem.
- The UDP probes rely on `__ip4_datagram_connect` and `__ip6_datagram_connect`. `install.sh` stops
  if your kernel does not have them.

## Similar tools

- [OpenSnitch](https://github.com/evilsocket/opensnitch) and Little Snitch for Linux are
  interactive application firewalls. They can block, and they are built for a desktop with someone
  answering prompts.
- [picosnitch](https://github.com/elesiuta/picosnitch) logs per-executable connections to SQLite, with
  a web UI and notifications.
- Heron observes AI agent traffic with eBPF, including TLS plaintext.

llm-egress-watch is narrower. It targets headless servers and has per-engine allow lists made for
inference stacks. Container attribution, an alert once per new destination for cron, and no
external lookups are part of the design.

## Tests

```
python3 -m pytest -q tests
```

## License

MIT
