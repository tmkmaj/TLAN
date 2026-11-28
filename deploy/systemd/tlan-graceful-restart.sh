#!/usr/bin/env bash
# Restart the managed TLAN systemd service cleanly under single-writer store locking.
# Stopping the active service first lets it flush deferred state, drain existing relay
# sessions cleanly, and release its exclusive data_dir lock before the new instance starts.
set -euo pipefail

SERVICE=tlan.service
BINARY=/opt/tlan/tlan-server
RUN_USER=tlan
WORKDIR=/var/lib/tlan

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
log() { printf '[tlan] %s\n' "$*"; }

[[ $(id -u) -eq 0 ]] || die 'run as root'
[[ -x $BINARY ]] || die "missing executable: $BINARY"
command -v systemctl >/dev/null || die 'systemctl is required'
id "$RUN_USER" >/dev/null 2>&1 || die "missing service account: $RUN_USER"
[[ -d $WORKDIR ]] || die "missing working directory: $WORKDIR"

if systemctl is-active --quiet "$SERVICE"; then
  log "stopping active $SERVICE cleanly to release single-writer store locks"
  systemctl stop "$SERVICE"
fi

log "starting $SERVICE"
systemctl start "$SERVICE"
for _ in $(seq 1 40); do
  if systemctl is-active --quiet "$SERVICE"; then
    log "$SERVICE is active"
    exit 0
  fi
  sleep 0.25
done

journalctl -u "$SERVICE" -n 80 --no-pager || true
die "$SERVICE failed to become active"
