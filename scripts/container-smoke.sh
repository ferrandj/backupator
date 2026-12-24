#!/usr/bin/env bash
# Smoke test of the built image. Usage: scripts/container-smoke.sh <image>
# Proves, with the real container: it starts and is healthy, a backup made from the web API restores identically,
# settings survive restart AND recreate, the CLI restores "anywhere" with only the key file, a restore killed in the
# middle resumes to an identical result, and a data folder problem is explained instead of failing silently.
set -euo pipefail
IMG="${1:?image name}"
NAME="backupator-smoke-$$"
WORK="$(mktemp -d)"
PORT=18089
cleanup() { docker rm -f "$NAME" "$NAME-cli" >/dev/null 2>&1 || true; sudo rm -rf "$WORK" 2>/dev/null || rm -rf "$WORK" || true; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; docker logs "$NAME" 2>&1 | tail -30 || true; exit 1; }
json() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }
api() { curl -fsS -H 'X-Backupator: 1' -H 'Content-Type: application/json' "$@"; }

mkdir -p "$WORK/data" "$WORK/src/photos/2025" "$WORK/backups" "$WORK/restore"
chmod 777 "$WORK/backups" "$WORK/restore"
echo "bonjour" > "$WORK/src/photos/readme.txt"
head -c 150000000 /dev/urandom > "$WORK/src/photos/2025/video.mp4"
seq 1 200000 > "$WORK/src/photos/2025/numbers.txt"
ln -s readme.txt "$WORK/src/photos/link"
mkdir -p "$WORK/src/photos/empty"

run() {
  docker run -d --name "$NAME" -p "$PORT:8080" -e TZ=Europe/Paris \
    -v "$WORK/data:/data" -v "$WORK/src:/sources:ro" -v "$WORK/backups:/backups" -v "$WORK/restore:/restore" "$@" "$IMG" >/dev/null
}
wait_up() { for _ in $(seq 1 60); do curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && return 0; sleep 0.5; done; fail "server did not come up"; }
wait_idle() {
  for _ in $(seq 1 240); do
    S=$(curl -fsS "http://127.0.0.1:$PORT/api/status")
    if [ "$(echo "$S" | json 'd["current"] is None and not d["queue"] and not d.get("pending")')" = "True" ]; then return 0; fi
    sleep 0.5
  done
  fail "task did not finish"
}
last_status() { curl -fsS "http://127.0.0.1:$PORT/api/history" | json 'd["runs"][0]["status"]'; }

echo "== rclone (Proton Drive) is in the image, with the CA certificates it needs for TLS"
docker run --rm --entrypoint rclone "$IMG" version | head -1 | grep -q '^rclone v' || fail "rclone missing from the image"
docker run --rm --entrypoint sh "$IMG" -c 'test -s /etc/ssl/certs/ca-certificates.crt' || fail "CA certificates missing (rclone needs them)"

echo "== start"
run; wait_up
curl -fs "http://127.0.0.1:$PORT/" | grep -q 'Backupator' || fail "web page not served"
curl -fs "http://127.0.0.1:$PORT/app.js" -o /dev/null || fail "app.js not served"
docker logs "$NAME" 2>&1 | grep -q "version ci-smoke" || fail "version not reported in the log"
docker logs "$NAME" 2>&1 | grep -q "timezone Europe/Paris" || fail "time zone not applied"
docker exec "$NAME" backupator --version | grep -q backupator || fail "CLI not available in the image"

echo "== key, job and a first backup through the API"
KEY=$(api -X POST "http://127.0.0.1:$PORT/api/keys" -d '{"name":"smoke"}' | json 'd["key"]["id"]')
api -X POST "http://127.0.0.1:$PORT/api/key-password" -d '{"new":"smoke-download"}' >/dev/null
api -X POST "http://127.0.0.1:$PORT/api/keys/$KEY/export" -d '{"password":"smoke-download"}' | json 'd["text"]' > "$WORK/key.txt"
grep -q "BEGIN BACKUPATOR KEY" "$WORK/key.txt" || fail "key export"
JOB=$(api -X POST "http://127.0.0.1:$PORT/api/jobs" -d "{\"name\":\"photos\",\"source\":\"/sources/photos\",\"key_id\":\"$KEY\",\"schedule\":\"30 2 * * *\",\"destination\":{\"type\":\"local\",\"path\":\"/backups/photos\"}}" | json 'd["job"]["id"]')
api -X POST "http://127.0.0.1:$PORT/api/jobs/$JOB/run" >/dev/null
wait_idle
[ "$(last_status)" = "success" ] || fail "backup failed: $(curl -fsS "http://127.0.0.1:$PORT/api/history")"
ls "$WORK/backups/photos/snapshots" | grep -q . || fail "no snapshot written to the destination"
if grep -rq "bonjour" "$WORK/backups"; then fail "plaintext found at the destination"; fi

echo "== MCP: a token in a header gives an AI client the same control"
MCP_TOKEN=$(api -X POST "http://127.0.0.1:$PORT/api/mcp/tokens" -d '{"name":"smoke"}' | json 'd["secret"]')
mcp() { curl -sS -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' "http://127.0.0.1:$PORT/mcp" -d "$2"; }
mcp "$MCP_TOKEN" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
  | json 'd["result"]["serverInfo"]["name"]' | grep -q backupator || fail "MCP initialize"
mcp "$MCP_TOKEN" '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_snapshots","arguments":{"job_id":"'"$JOB"'"}}}' \
  | json 'd["result"]["isError"]' | grep -q False || fail "MCP list_snapshots"
[ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Authorization: Bearer bkp_wrong' -H 'Content-Type: application/json' "http://127.0.0.1:$PORT/mcp" -d '{"jsonrpc":"2.0","id":1,"method":"ping"}')" = "401" ] || fail "MCP accepted a wrong token"

echo "== restart the same container, then recreate it (like an update)"
docker restart "$NAME" >/dev/null; wait_up
[ "$(api "http://127.0.0.1:$PORT/api/settings" | json 'len(d["jobs"])')" = "1" ] || fail "job lost after restart"
docker rm -f "$NAME" >/dev/null; run; wait_up
[ "$(api "http://127.0.0.1:$PORT/api/settings" | json 'd["jobs"][0]["job"]["name"]')" = "photos" ] || fail "job lost after recreate"
[ "$(api "http://127.0.0.1:$PORT/api/jobs/$JOB/snapshots" | json 'len(d["snapshots"])')" = "1" ] || fail "snapshot not listed after recreate"

echo "== incremental backup: nothing changed, nothing uploaded"
api -X POST "http://127.0.0.1:$PORT/api/jobs/$JOB/run" >/dev/null
wait_idle
[ "$(curl -fsS "http://127.0.0.1:$PORT/api/history" | json 'd["runs"][0]["details"]["packs"]')" = "0" ] || fail "unchanged data was uploaded again"

echo "== container updated in the middle of a backup: it stops cleanly and continues by itself"
mkdir -p "$WORK/src/big"
for i in $(seq 1 30); do head -c 3000000 /dev/urandom > "$WORK/src/big/f$i.bin"; done
BIG=$(api -X POST "http://127.0.0.1:$PORT/api/jobs" -d "{\"name\":\"big\",\"source\":\"/sources/big\",\"key_id\":\"$KEY\",\"compression\":19,\"destination\":{\"type\":\"local\",\"path\":\"/backups/big\"}}" | json 'd["job"]["id"]')
api -X POST "http://127.0.0.1:$PORT/api/jobs/$BIG/run" >/dev/null
for _ in $(seq 1 600); do
  [ "$(curl -fsS "http://127.0.0.1:$PORT/api/status" | json '(d["current"] or {}).get("progress", {}).get("files_done", 0) >= 5')" = "True" ] && break
  sleep 0.1
done
docker stop -t 60 "$NAME" >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$NAME")" = "0" ] || fail "the app did not stop cleanly"
docker logs "$NAME" 2>&1 | grep -q "it continues at the next start" || fail "the backup was not paused"
docker start "$NAME" >/dev/null; wait_up; wait_idle
RUNS=$(curl -fsS "http://127.0.0.1:$PORT/api/history")
[ "$(echo "$RUNS" | json 'd["runs"][0]["trigger"] + ":" + d["runs"][0]["status"]')" = "resume:success" ] || fail "the backup did not continue after the update: $(echo "$RUNS" | head -c 600)"
[ "$(echo "$RUNS" | json 'd["runs"][1]["status"]')" = "interrupted" ] || fail "the update was not recorded as a pause"
[ "$(echo "$RUNS" | json 'd["runs"][0]["details"]["files_resumed"] >= 3')" = "True" ] || fail "the resumed backup started over"

echo "== restore through the API"
api -X POST "http://127.0.0.1:$PORT/api/jobs/$JOB/restore" -d '{"snapshot":"latest","target":"/restore/api"}' >/dev/null
wait_idle
[ "$(last_status)" = "success" ] || fail "restore failed"
diff -r "$WORK/src/photos" "$WORK/restore/api" || fail "restored files differ"
[ "$(readlink "$WORK/restore/api/link")" = "readme.txt" ] || fail "symlink not restored"
docker rm -f "$NAME" >/dev/null

echo "== restore anywhere with the CLI and only the key file, killed in the middle, then resumed"
CLI=(docker run --rm --name "$NAME-cli" -v "$WORK/backups:/backups:ro" -v "$WORK/key.txt:/key.txt:ro" -v "$WORK/restore:/restore" "$IMG")
"${CLI[@]}" snapshots --key /key.txt --local /backups/photos | grep -q photos || fail "CLI cannot list snapshots"
docker run -d --name "$NAME-cli" -v "$WORK/backups:/backups:ro" -v "$WORK/key.txt:/key.txt:ro" -v "$WORK/restore:/restore" -e BACKUPATOR_HOSTNAME=x "$IMG" \
  restore --key /key.txt --local /backups/photos --to /restore/cli >/dev/null
# kill it as soon as the big file is being written (a power cut in the middle of a file)
for _ in $(seq 1 1500); do [ -e "$WORK/restore/cli/2025/.video.mp4.bkp-part" ] && break; sleep 0.02; done
docker kill "$NAME-cli" >/dev/null 2>&1 || true
docker rm -f "$NAME-cli" >/dev/null 2>&1 || true
[ -e "$WORK/restore/cli/2025/.video.mp4.bkp-part" ] || fail "the restore was not interrupted in the middle of a file"
[ -e "$WORK/restore/cli/2025/video.mp4" ] && fail "an incomplete file carries its final name"
"${CLI[@]}" restore --key /key.txt --local /backups/photos --to /restore/cli
diff -r "$WORK/src/photos" "$WORK/restore/cli" || fail "resumed restore differs"
"${CLI[@]}" restore --key /key.txt --local /backups/photos --to /restore/cli | grep -q "0 MB downloaded" || fail "restoring again should download nothing"
"${CLI[@]}" check --key /key.txt --local /backups/photos --deep | grep -q OK || fail "deep check failed"
OTHER=$(mktemp); "${CLI[@]}" keygen --out /restore/other.key >/dev/null
if "${CLI[@]}" snapshots --key /restore/other.key --local /backups/photos 2>"$OTHER"; then fail "a wrong key was accepted"; fi
grep -q "wrong key" "$OTHER" || fail "wrong key not explained: $(cat "$OTHER")"

echo "== an unwritable data folder is explained"
RO="$(mktemp -d)"; chmod 555 "$RO"
OUT=$(docker run --rm --user 4321:4321 -v "$RO:/data" "$IMG" 2>&1 || true)
rmdir "$RO" 2>/dev/null || true
echo "$OUT" | grep -q "not writable" || fail "no clear message for a read-only data folder: $OUT"

echo "== optional password"
run -e AUTH_USER=admin -e AUTH_PASSWORD=pw; wait_up
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/settings")" = "401" ] || fail "password not enforced"
curl -fs -u admin:pw "http://127.0.0.1:$PORT/api/settings" >/dev/null || fail "password not accepted"
[ "$(docker inspect -f '{{.State.Health.Status}}' "$NAME" 2>/dev/null || echo none)" != "unhealthy" ] || fail "unhealthy"

echo "OK: container smoke test passed"
