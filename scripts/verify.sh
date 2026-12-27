#!/usr/bin/env bash
set -euo pipefail

auth_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
banking_root="$(dirname "$auth_root")"

# Docker Desktop on macOS exposes a different host socket than the path inside
# the Linux VM. Keep the resource reaper enabled and mount the VM's socket.
if [[ "$(uname -s)" == "Darwin" ]]; then
  export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE="${TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE:-/var/run/docker.sock}"
  if [[ -z "${DOCKER_HOST:-}" ]]; then
    export DOCKER_HOST="$(docker context inspect --format '{{.Endpoints.docker.Host}}')"
  fi
fi

mvn -B -ntp -f "$auth_root/../obs-tls/pom.xml" install -DskipTests
mvn -B -ntp -f "${banking_root}/obs-audit-service/pom.xml" -pl api -am install
mvn -B -ntp -f "$banking_root/obs-messaging-contract/pom.xml" install
mvn -B -ntp -f "$banking_root/obs-messaging/pom.xml" install
for service in obs-mfa-service obs-anti-fraud-service obs-corporate-access-service; do
  mvn -B -ntp -f "$banking_root/$service/pom.xml" -pl api -am install
done
mvn -B -ntp -f "$auth_root/pom.xml" verify
