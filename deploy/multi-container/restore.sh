#!/usr/bin/env bash
#
# Restore the /data volume of the multi-container deployment from an archive made by backup.sh.
#
# Stops every Qertum container, then runs the single-container restore.sh against qertum-data-init, the
# only container that mounts the whole volume. That script asks for confirmation first; declining
# (or any failure) restarts the others again. Valkey keeps running. # qertum-cache keeps running
#
# Usage: ./restore.sh <archive.tar.gz>
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VOLUME_CONTAINER="qertum-data-init"
OTHERS="qertum-apiservice qertum-identityservice qertum-webfrontend qertum-acmeservice qertum-estservice qertum-queueconsumer"

stopped=""
restart_others() {
  # Re-run the initializer on the restored volume: an archive from before 1.0.0-rc8 has no
  # identity/audit-logs, which API and the queue consumer mount read-only and cannot start without.
  if [ -n "${stopped}" ]; then
    docker start -a "${VOLUME_CONTAINER}" >/dev/null || echo "warning: qertum-data-init failed; run docker compose up -d" >&2
  fi
  for c in ${stopped}; do
    echo "Restarting ${c}..."
    docker start "${c}" >/dev/null || echo "warning: could not restart ${c}" >&2
  done
}
trap restart_others EXIT

for c in ${OTHERS}; do
  if [ "$(docker inspect -f '{{.State.Running}}' "${c}" 2>/dev/null || echo false)" = "true" ]; then
    echo "Stopping ${c}..."
    docker stop "${c}" >/dev/null
    stopped="${stopped} ${c}"
  fi
done

"${SCRIPT_DIR}/../single-container/restore.sh" "${1:?usage: restore.sh <archive.tar.gz>}" "${VOLUME_CONTAINER}"
