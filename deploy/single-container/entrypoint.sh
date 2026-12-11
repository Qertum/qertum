#!/usr/bin/env bash
#
# Entrypoint for the single-container Qertum stack.
#
# Responsibilities:
#   1. Derive the cross-service configuration the Aspire AppHost normally injects,
#      wiring every service over localhost / the host's public URLs.
#   2. Keep all mutable state on the /data volume so redeploys never lose the CA,
#      the database, the Data Protection keyring or the identity provider's users.
#   3. Launch Valkey and the five services under runit (runsvdir), and shut them down cleanly on
#      SIGTERM.
#
set -euo pipefail

DATA_DIR="/data"
IDENTITY_DATA_DIR="${DATA_DIR}/identity"
IDENTITY_APP_DIR="/app/identityservice"

# ---------------------------------------------------------------------------
# Privilege drop. The container starts as root only so it can make /data writable for
# the unprivileged `app` user (UID 1654, from the base image): a volume written by an
# older, root-running image is re-owned once. Then this script re-executes itself as
# `app`, so Valkey, runit and every .NET process run without root. Started with
# `--user` (already non-root) it skips all of this and expects a writable /data.
# ---------------------------------------------------------------------------
adopt_identity_item() {
  local name="$1"
  local app_path="${IDENTITY_APP_DIR}/${name}"
  local vol_path="${IDENTITY_DATA_DIR}/${name}"
  if [ -L "${app_path}" ]; then
    rm -f "${app_path}"
  elif [ -e "${app_path}" ]; then
    if [ ! -e "${vol_path}" ]; then
      mv "${app_path}" "${vol_path}"
      echo "Moved ${name} onto the volume."
    else
      echo "WARNING: ${app_path} and ${vol_path} both exist; keeping the volume's copy." >&2
    fi
  fi
}

if [ "$(id -u)" = "0" ]; then
  mkdir -p "${DATA_DIR}" "${IDENTITY_DATA_DIR}"

  # Images before IdentityService__DataPath (below) kept some state in the image's
  # writable layer, partly symlinked onto /data: move any real file still there onto
  # the volume (unless the volume already has it), and drop the old symlinks. Needs
  # root because the app directory is owned by root. State lost to an earlier
  # container re-creation cannot be recovered here.
  for item in clients.json users.json roles.json keys secret-storage secret-storage.json \
              audit-logs api-client-secret.txt; do
    adopt_identity_item "${item}"
  done

  app_uid="$(id -u app)"
  if [ "$(stat -c %u "${DATA_DIR}")" != "${app_uid}" ] || find "${DATA_DIR}" -not -user app -print -quit | grep -q .; then
    echo "Making ${DATA_DIR} writable for the unprivileged app user (one-time after an upgrade)..."
    chown -R app:app "${DATA_DIR}" || echo "WARNING: could not chown ${DATA_DIR}; the services may be unable to write to it." >&2
  fi

  # Every service writes its log to /dev/stdout and /dev/stderr. The container's own
  # stdout/stderr belong to root, so without this the unprivileged user gets EACCES and
  # no service starts. Hand them to `app`; best effort, a runtime that already allows
  # writing needs nothing.
  # (Address this shell's descriptors through $$: a redirect on the chown command itself would
  # replace the very stderr it is meant to hand over.)
  chown app:app /proc/$$/fd/1 /proc/$$/fd/2 2>/dev/null || chmod o+w /proc/$$/fd/1 /proc/$$/fd/2 2>/dev/null || true

  export HOME=/home/app
  # `--init-groups` would reset the supplementary groups to those of `app` and silently drop the one
  # `group_add` / `--group-add` grants for the TPM device, so LocalTpm could never open /dev/tpmrm0.
  # Keep the groups the runtime added, minus root's group 0.
  app_groups="$(id -G app | tr ' ' ',')"
  extra_groups="$(id -G | tr ' ' '\n' | grep -vx 0 | paste -sd, - || true)"
  exec setpriv --reuid=app --regid=app --groups "${app_groups}${extra_groups:+,${extra_groups}}" "$0" "$@"
fi

mkdir -p "${DATA_DIR}" "${IDENTITY_DATA_DIR}"

# ---------------------------------------------------------------------------
# Public host + ports. With direct port exposure the browser and ACME clients
# reach the services at http://<QERTUM_HOST>:<port>, so the OIDC authority and
# ACME base URL must be the host-reachable address, not localhost.
# ---------------------------------------------------------------------------
QERTUM_HOST="${QERTUM_HOST:-localhost}"
WEB_PORT="${WEB_PORT:-8080}"
IDENTITY_PORT="${IDENTITY_PORT:-8081}"
API_PORT="${API_PORT:-8082}"
ACME_PORT="${ACME_PORT:-8083}"

# The scheme browsers use for web, identity and API. "https" is for a TLS-terminating proxy in front of those three
# ports (README, "TLS / exposing beyond the LAN"). ACME is deliberately not covered: it must not sit behind such a proxy,
# so its URLs stay plain http.
QERTUM_PUBLIC_SCHEME="${QERTUM_PUBLIC_SCHEME:-http}"
case "${QERTUM_PUBLIC_SCHEME}" in
  http|https) ;;
  *)
    echo "ERROR: QERTUM_PUBLIC_SCHEME must be http or https, not '${QERTUM_PUBLIC_SCHEME}'." >&2
    exit 64
    ;;
esac

if [ "${QERTUM_PUBLIC_SCHEME}" = "http" ]; then
  echo "WARNING: QERTUM_PUBLIC_SCHEME is http: sign-in, access tokens and the admin password cross the network" >&2
  echo "         unencrypted. Use it only on a trusted network; otherwise put a TLS-terminating proxy in front and set" >&2
  echo "         QERTUM_PUBLIC_SCHEME=https." >&2
fi

if [ "${QERTUM_HOST}" = "localhost" ]; then
  echo "WARNING: QERTUM_HOST is 'localhost'. Set it to the Unraid host IP/hostname" >&2
  echo "         (e.g. -e QERTUM_HOST=192.168.1.50) or browser login and ACME will fail." >&2
fi
echo "NOTE: open Qertum at ${QERTUM_PUBLIC_SCHEME}://${QERTUM_HOST}:${WEB_PORT} exactly. Sign-in accepts only this" >&2
echo "      address; localhost, 127.0.0.1 or another name or IP fails with ID2043 (redirect_uri not valid)." >&2

# ---------------------------------------------------------------------------
# IdentityService's client-seeding secret (used only to seed/verify OpenIddict
# client entries, e.g. qca — ApiService no longer participates in this,
# it validates bearer tokens as plain OIDC JWTs, not via introspection).
# Provide it via QERTUM_API_INTROSPECTION_SECRET, otherwise generate once and
# persist on the volume so it stays stable across restarts/redeploys.
# ---------------------------------------------------------------------------
SECRET_FILE="${DATA_DIR}/.api-introspection-secret"
if [ -z "${QERTUM_API_INTROSPECTION_SECRET:-}" ]; then
  if [ -f "${SECRET_FILE}" ]; then
    QERTUM_API_INTROSPECTION_SECRET="$(cat "${SECRET_FILE}")"
  else
    QERTUM_API_INTROSPECTION_SECRET="$(head -c 32 /dev/urandom | base64 | tr -d '/+=' )"
    printf '%s' "${QERTUM_API_INTROSPECTION_SECRET}" > "${SECRET_FILE}"
    chmod 600 "${SECRET_FILE}"
    echo "Generated a new API introspection secret at ${SECRET_FILE}."
  fi
fi

# ---------------------------------------------------------------------------
# Cross-service configuration (exported -> inherited by every service runit starts).
# Setting variables that a given service ignores is harmless.
# ---------------------------------------------------------------------------
export ASPNETCORE_ENVIRONMENT="${ASPNETCORE_ENVIRONMENT:-Production}"

# Shared SQLite DB for api/acme/consumer. The CA files (CaData/), Data Protection
# keyring (DataProtection-Keys/) and audit logs (audit-logs/) are derived from this
# directory, so they all land on the volume automatically.
export ConnectionStrings__CertificateRequests="Data Source=${DATA_DIR}/certificate-requests.db"

# Shared Valkey cache (Redis-compatible; run by runit in this container, loopback only). Without it each process
# keeps its own in-memory cache, so a CRL published or evicted by queueconsumer would
# never reach apiservice, which serves /crl.
export ConnectionStrings__cache="127.0.0.1:6379"


# Everything IdentityService owns: users/clients/roles, keys/ and the key that
# protects them (secret-storage/), its audit log, and its OpenIddict store.
export IdentityService__DataPath="${IDENTITY_DATA_DIR}"
export ConnectionStrings__Identity="Data Source=${IDENTITY_DATA_DIR}/identity.db"

# OIDC authority for Web's login flow — must be browser-reachable.
export IdentityService__Authority="${QERTUM_PUBLIC_SCHEME}://${QERTUM_HOST}:${IDENTITY_PORT}"

# Fed into ClientSeedHostedService so it seeds a stable qertum-api client secret
# in clients.json across restarts/redeploys (see the SECRET_FILE block above).
export IdentityService__ApiClientSecret="${QERTUM_API_INTROSPECTION_SECRET}"

# Optional operator-chosen password for the first-run admin account. Unset means the
# well-known default, which the first login is forced to change.
export IdentityService__SeedAdminPassword="${IdentityService__SeedAdminPassword:-}"

# ApiService validates bearer tokens as standard OIDC JWTs against the issuer above —
# it needs no client secret of its own. Identity:Authority must be browser/worker-reachable
# (same host:port as IdentityService__Authority) and, while this deployment is plain HTTP
# (the default), RequireHttpsMetadata must be off to match. With QERTUM_PUBLIC_SCHEME=https it is on.
if [ "${QERTUM_PUBLIC_SCHEME}" = "https" ]; then
  secure_default=true; insecure_default=false
else
  secure_default=false; insecure_default=true
fi
export Identity__Authority="${QERTUM_PUBLIC_SCHEME}://${QERTUM_HOST}:${IDENTITY_PORT}"
export Identity__RequireHttpsMetadata="${Identity__RequireHttpsMetadata:-${secure_default}}"

# Web -> API is server-side only (Blazor Server circuit), so it can stay on localhost, on the port the API
# listens on inside this container (service/apiservice/run). API_PORT is only the published port: using it here
# refused every call whenever the API was published on another host port (-p 9082:8082 -e API_PORT=9082).
export ApiService__BaseUrl="http://localhost:8082"

# ACME directory/resource links advertised to certbot/cert-manager.
export Acme__BaseUrl="http://${QERTUM_HOST}:${ACME_PORT}"

# Display only: the URL the Web UI prints in its automation snippets for pipelines.
export Automation__ApiUrl="${QERTUM_PUBLIC_SCHEME}://${QERTUM_HOST}:${API_PORT}"

# Display only: the customer's tenant name on the dashboard, optionally linked. Unset shows nothing.
export Tenant__Name="${QERTUM_TENANT_NAME:-}"
export Tenant__Link="${QERTUM_TENANT_NAME_LINK:-}"

# The enrollment wizard offers ACME, with its client setup examples, only when it
# knows the directory URL. EST is not in this image, so no EST URL.
export Enrollment__AcmeDirectoryUrl="http://${QERTUM_HOST}:${ACME_PORT}/acme/directory"

# Drives ClientSeedHostedService to register the web app's redirect URIs
# (<base>/signin-oidc, <base>/signout-callback-oidc) without editing clients.json.
export "Services__webfrontend__${QERTUM_PUBLIC_SCHEME}__0=${QERTUM_PUBLIC_SCHEME}://${QERTUM_HOST}:${WEB_PORT}"

# ClientSeedHostedService only reads Services__webfrontend__* when this is on
# (default: Development only). This deployment runs Production but injects the
# variable deliberately, so opt in explicitly.
export IdentityService__EnableServiceDiscoveryRedirectUris="${IdentityService__EnableServiceDiscoveryRedirectUris:-true}"

# Plain-HTTP transport for the OIDC server and client metadata (the LAN default). With
# QERTUM_PUBLIC_SCHEME=https the secure values are the defaults; either can still be set explicitly.
export IdentityService__DisableTransportSecurity="${IdentityService__DisableTransportSecurity:-${insecure_default}}"
export OpenIdConnect__RequireHttpsMetadata="${OpenIdConnect__RequireHttpsMetadata:-${secure_default}}"

# Behind the TLS proxy that QERTUM_PUBLIC_SCHEME=https stands for, web, identity and API see the proxy's
# plain-http hop and must take the client's scheme and address from X-Forwarded-Proto/-For: without it the
# identity service refuses every request ("This server only accepts HTTPS requests") and builds http URLs.
# The headers are honoured only from QERTUM_TRUSTED_PROXIES (required here): anyone else reaching 8080-8082
# could otherwise claim https or any client address. ACME never sits behind a proxy, so its service unsets the
# switch (service/acmeservice/run).
if [ "${QERTUM_PUBLIC_SCHEME}" = "https" ]; then
  if [ -z "${QERTUM_TRUSTED_PROXIES:-}" ]; then
    echo "error: QERTUM_PUBLIC_SCHEME=https needs QERTUM_TRUSTED_PROXIES: the IP address or network of the TLS proxy (for example 172.18.0.0/16 for its Docker network), the only source whose X-Forwarded-Proto and X-Forwarded-For headers web, identity and API accept." >&2
    exit 64
  fi
  export ASPNETCORE_FORWARDEDHEADERS_ENABLED="${ASPNETCORE_FORWARDEDHEADERS_ENABLED:-true}"
  export ForwardedHeaders__TrustedProxies="${QERTUM_TRUSTED_PROXIES}"
fi

echo "Qertum single-container starting:"
echo "  Web      ${QERTUM_PUBLIC_SCHEME}://${QERTUM_HOST}:${WEB_PORT}"
echo "  Identity ${QERTUM_PUBLIC_SCHEME}://${QERTUM_HOST}:${IDENTITY_PORT}"
echo "  API      ${QERTUM_PUBLIC_SCHEME}://${QERTUM_HOST}:${API_PORT}"
echo "  ACME     http://${QERTUM_HOST}:${ACME_PORT}/acme/directory"
echo "  Data     ${DATA_DIR}"

# ---------------------------------------------------------------------------
# Run the services. runit's service directory must be writable (runsv keeps its control files
# in it) and /etc is not, so the read-only templates from the image are copied to /tmp first.
# runsvdir starts one runsv per service; runsv restarts a service that exits, after a second.
# The container's PID 1 is tini, which reaps orphans and forwards signals to this script: on
# SIGTERM/SIGINT the trap asks every service to stop (TERM, then exit) and waits for them, so
# `docker stop` is graceful instead of a SIGKILL after the grace period.
# ---------------------------------------------------------------------------
SVC_DIR="${QERTUM_SVC_DIR:-/tmp/qertum-svc}"
rm -rf "${SVC_DIR}"
mkdir -p "${SVC_DIR}"
cp -R /etc/qertum/service/. "${SVC_DIR}/"

runsvdir -P "${SVC_DIR}" &
RUNSVDIR_PID=$!

shutdown() {
  echo "Stopping services..."
  sv -w 60 exit "${SVC_DIR}"/* || true
  kill -HUP "${RUNSVDIR_PID}" 2>/dev/null || true
}
trap shutdown TERM INT

# `wait` returns as soon as the trap has run; wait again for runsvdir to finish going away.
wait "${RUNSVDIR_PID}" || true
wait "${RUNSVDIR_PID}" 2>/dev/null || true
