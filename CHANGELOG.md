# Changelog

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
