#!/usr/bin/env bash
# Build and start the local test bed, then mint test tokens.
set -euo pipefail
cd "$(dirname "$0")"
ARCH=$(docker version -f '{{.Server.Arch}}')
echo "==> building linux/$ARCH binaries"
(cd .. && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -o testbed/target/ssh-mcp-helper ./cmd/ssh-mcp-helper \
       && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -o testbed/target/ssh-mcp-agent ./cmd/ssh-mcp-agent \
       && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -ldflags "-X main.version=${VERSION:-dev}" -o testbed/server/ssh-mcp ./cmd/ssh-mcp)

rm -rf server/etc state && mkdir -p server/etc state
cp etc-template/* server/etc/
# Incident mode for the runtime evidence tests: on for web-1 until tomorrow,
# expired for web-2 (until is required and at most 30 days ahead).
UNTIL=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+1d +%Y-%m-%dT%H:%M:%SZ)
cat >> server/etc/policy.yaml <<POLICY
incident_mode:
  - { name: e2e-web-1, ticket: INC-0001, ids: [web-1, web-1a, web-3], until: "$UNTIL", memory_capture: true }
  - { name: e2e-expired, ids: [web-2], until: "2026-01-01T00:00:00Z" }
POLICY
cp ../deploy/install-agent.sh ../deploy/ssh-mcp-agent.service target/
cp ../deploy/bootstrap-target.sh ../deploy/ssh-mcp-root-report.socket ../deploy/ssh-mcp-root-report.service ../deploy/ssh-mcp-root-report-memory.conf target/
go run ../cmd/ssh-mcp audit keygen -out server/etc/audit.key
CONSOLE_PW=$(openssl rand -base64 18)
echo "$CONSOLE_PW" > state/console.password
HASH=$(echo "$CONSOLE_PW" | go run ../cmd/ssh-mcp console passwd 2>/dev/null)
printf 'console:\n  listen: 0.0.0.0:8444\n  user: admin\n  timezone: UTC\n  password_hash: "%s"\n' "$HASH" >> server/etc/ssh-mcp.yaml
echo "==> creating test CA"
go run ../cmd/ssh-mcp ca init -key server/etc/ca_key > target/ssh-mcp-ca.pub

echo "==> creating jump-host key"
ssh-keygen -q -t ed25519 -N '' -C ssh-mcp-jump -f server/etc/jump_key
cp server/etc/jump_key.pub bastion/authorized_keys && rm server/etc/jump_key.pub

echo "==> evidence bucket TLS (MinIO) and the check-in agent CA"
rm -rf minio && mkdir -p minio/certs
# Named-curve keys (LibreSSL's -newkey ec writes explicit parameters, which
# Go refuses).
openssl ecparam -name prime256v1 -genkey -noout -out state/s3-ca.key
openssl ecparam -name prime256v1 -genkey -noout -out minio/certs/private.key
openssl req -x509 -new -sha256 -key state/s3-ca.key -days 2 -subj /CN=testbed-s3-ca \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -out server/etc/s3-ca.pem
openssl req -new -key minio/certs/private.key -subj /CN=minio -out state/minio.csr
openssl x509 -req -sha256 -in state/minio.csr -CA server/etc/s3-ca.pem -CAkey state/s3-ca.key -CAcreateserial -days 2 \
  -extfile <(printf 'subjectAltName=DNS:minio\nextendedKeyUsage=serverAuth\n') -out minio/certs/public.crt 2>/dev/null
chmod 0644 minio/certs/private.key # read by the MinIO container user; test bed only
cp server/etc/s3-ca.pem target/s3-ca.pem
cat >> server/etc/ssh-mcp.yaml <<'AGENTS'
agents:
  listen: 0.0.0.0:8445
  server_names: [server]
  ca_key: agent_ca.key
  ca_cert: agent_ca.pem
  task_key: task.key
  heartbeat_minutes: 1
  evidence_s3: { bucket: evidence, prefix: agent/, region: us-east-1, endpoint: "https://minio:9000", ca_file: s3-ca.pem }
AGENTS
go run ../cmd/ssh-mcp agent ca-init -config server/etc/ssh-mcp.yaml
cp server/etc/agent_ca.pem target/agent-ca.pem

echo "==> resetting this project's containers and volume"
docker compose down -v --remove-orphans >/dev/null 2>&1 || true

echo "==> building target"
docker compose build target
HOSTKEY=$(docker compose run --rm --no-deps target cat /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $1" "$2}')
{ echo "web-1 $HOSTKEY"; echo "db-1 $HOSTKEY"; echo "web-2 $HOSTKEY"; } > server/etc/known_hosts

echo "==> building bastion"
docker compose build bastion
JUMPKEY=$(docker compose run --rm --no-deps bastion cat /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $1" "$2}')
echo "bastion $JUMPKEY" > server/etc/jump_known_hosts

echo "==> building server and starting"
docker compose build agenthost
docker compose build server
docker compose up -d --force-recreate
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:18471/healthz >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS http://127.0.0.1:18471/healthz

echo "==> minting test tokens"
for b in ops-bot log-bot stranger; do
  docker compose exec -T server ssh-mcp token create -config /etc/ssh-mcp/ssh-mcp.yaml -name "$b" -owner testbed -ttl 24h > "state/$b.token"
  [ -s "state/$b.token" ] || { echo "token $b not created" >&2; exit 1; }
done
echo "==> creating the evidence bucket"
docker compose exec -T minio sh -c 'mc alias set bed https://127.0.0.1:9000 "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" --insecure >/dev/null && mc mb --insecure --ignore-existing bed/evidence'

echo "==> enrolling the check-in agents"
for pair in target:web-1a agenthost:web-3; do
  svc=${pair%%:*}; host=${pair#*:}
  docker compose exec -T server ssh-mcp agent token -config /etc/ssh-mcp/ssh-mcp.yaml -host "$host" -ttl 1h 2>/dev/null |
    docker compose exec -T "$svc" sh -c 'umask 077; cat > /var/lib/ssh-mcp-agent/join-token && chown agent-ro: /var/lib/ssh-mcp-agent/join-token'
done
for _ in $(seq 1 45); do
  n=$(docker compose exec -T server ssh-mcp agent list -config /etc/ssh-mcp/ssh-mcp.yaml 2>/dev/null | grep -c 'active   last_seen=2' || true)
  [ "$n" = 2 ] && break
  sleep 1
done
docker compose exec -T server ssh-mcp agent list -config /etc/ssh-mcp/ssh-mcp.yaml
[ "$n" = 2 ] || { echo "agents did not check in" >&2; docker compose exec -T agenthost tail -20 /var/log/ssh-mcp-agent.log >&2; exit 1; }

echo "==> ready. Run: go test -tags e2e -count=1 ./testbed/e2e/"
echo "==> console: http://127.0.0.1:18473  user admin  password: $(cat state/console.password)"
