#!/usr/bin/env bash
# Installs llm-egress-watch: recorder as a systemd service, `egress-report` in /usr/local/bin.
#   sudo ./install.sh              install or update, then start the service
#   sudo ./install.sh --uninstall  stop and remove the service and the program (logs and config stay)
#   DESTDIR=/tmp/stage ./install.sh  stage the files only, no systemctl (packaging, tests)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
dest="${DESTDIR:-}"
lib="$dest/usr/local/lib/llm-egress-watch"
bin="$dest/usr/local/bin"
etc="$dest/etc/llm-egress-watch"
unit="$dest/etc/systemd/system/llm-egress-watch.service"

if [ "${1:-}" = "--uninstall" ]; then
  [ -z "$dest" ] && systemctl disable --now llm-egress-watch 2>/dev/null || true
  rm -f "$unit" "$bin/egress-report"
  rm -rf "$lib"
  [ -z "$dest" ] && systemctl daemon-reload
  echo "removed; logs in /var/log/llm-egress-watch and config in /etc/llm-egress-watch are kept"
  exit 0
fi

if [ -z "$dest" ]; then
  [ "$(id -u)" -eq 0 ] || { echo "run as root (sudo ./install.sh)" >&2; exit 1; }
  missing=""
  for c in bpftrace tcpdump python3 systemctl; do command -v "$c" >/dev/null || missing="$missing $c"; done
  [ -z "$missing" ] || { echo "missing:$missing (Debian/Ubuntu: apt install bpftrace tcpdump)" >&2; exit 1; }
  [ -r /sys/kernel/btf/vmlinux ] || echo "warning: no /sys/kernel/btf/vmlinux, bpftrace may not resolve kernel structs" >&2
  # the probe must compile and attach on this kernel before anything is installed
  # attaches the three probes and exits after one second; fails at once if a symbol is missing
  if ! timeout 30 bpftrace -e 'kprobe:tcp_connect,kprobe:__ip4_datagram_connect,kprobe:__ip6_datagram_connect { exit(); } interval:s:1 { exit(); }' >/dev/null 2>&1; then
    echo "error: bpftrace cannot attach the kprobes this tool needs on this kernel" >&2
    echo "       (tcp_connect, __ip4_datagram_connect, __ip6_datagram_connect); check: sudo bpftrace -l 'kprobe:*datagram_connect'" >&2
    exit 1
  fi
fi

install -d -m 755 "$lib" "$lib/config" "$bin" "$etc" "$(dirname "$unit")"
install -m 644 "$here/egress_recorder.py" "$here/egress_report.py" "$here/connect.bt" "$here/report.html" "$lib/"
install -m 644 "$here/config/categories.json" "$here/config/watched.example.json" "$lib/config/"
chmod 755 "$lib/egress_report.py"
ln -sf /usr/local/lib/llm-egress-watch/egress_report.py "$bin/egress-report"
if [ ! -e "$etc/watched.json" ]; then
  install -m 644 "$here/config/watched.example.json" "$etc/watched.json"
  echo "created $etc/watched.json from the example: trim it to the engines you run"
fi
install -m 644 "$here/deploy/llm-egress-watch.service" "$unit"

[ -n "$dest" ] && { echo "staged in $dest"; exit 0; }
systemctl daemon-reload
systemctl enable llm-egress-watch >/dev/null
systemctl restart llm-egress-watch
sleep 6
if systemctl is-active --quiet llm-egress-watch; then
  echo "llm-egress-watch is running. Try: egress-report --all   (as root, or as a user in group adm)"
else
  echo "the service did not start: journalctl -u llm-egress-watch -n 30" >&2
  exit 1
fi
