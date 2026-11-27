# Changelog

## Unreleased

- `egress_recorder.py`: at start, gives the log group (and mode 640) back to the files already in the
  log directory. systemd's `LogsDirectory=` chowns the whole tree to the service's user and group at
  every start, and only the file being written got the group back, so after a restart the report,
  run as a member of the log group, failed on every earlier day until it aged out of the window.
- `egress_recorder.py`: a line now takes the newest DNS answer for its address seen during the
  `NAME_WAIT` after the connect, instead of keeping the name found at connect time. bpftrace reports
  the connect before tcpdump hands over the answer that preceded it, so on a shared CDN address the
  line kept the name of whatever site anyone had last resolved there, and a scheduled job got blamed
  for a site another program had looked up minutes before. Names stay host-wide: another lookup of a
  different site on the same address within those seconds can still mislabel a line.

## 0.1.0 - 2026-11-14

First release.

- `egress_recorder.py`: root service that records every TCP and UDP connect to the internet with
  bpftrace, names addresses from DNS answers seen with tcpdump, and attributes each connection to a
  systemd unit, Docker container, executable and script path. Private networks are dropped.
- `egress-report`: verdicts against `watched.json` (expected, unexpected, to review), destinations
  by category with counters, `--check` for cron that alerts once per new destination, and a
  self-contained HTML page.
- Example `watched.json` for Ollama, vLLM, llama.cpp, ComfyUI and Open WebUI; local categories
  for Chinese clouds, telemetry, model hubs, cloud AI, code hosting and more.
- Hardening before release: DNS answers trusted only when incoming, from a configured resolver
  or the loopback stub, on an allowlisted interface (lo, default routes, routes to the resolvers,
  never container- or VM-facing ones unless set on purpose), with a capture forced to LINUX_SLL2
  that fails closed; port 53 to other servers, and UDP ports 0 and 65535, are recorded; `script`
  and `process` also match the parents of the process; inferred names never decide a verdict;
  records of processes that exited before attribution are flagged.
