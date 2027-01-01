#!/bin/sh
# Starts the demo shop, cuts the database pool, and checks that every signal
# shows it. Uses no model.
set -eu
cd "$(dirname "$0")/../.."
compose="docker compose -f deploy/demo/compose.yaml"
trap '$compose down -v >/dev/null 2>&1' EXIT
go build -o bin/incident-agent ./cmd/incident-agent
$compose up -d --build --quiet-pull
sleep 45 # normal traffic, to compare with
$compose run --rm setup pool

# try NAME JSON TEXT waits until the output of a tool has TEXT.
try() {
	i=0
	while [ $i -lt 30 ]; do
		if out=$(./bin/incident-agent tool -config deploy/demo/host.yaml -last 10m "$1" "$2" 2>&1) && echo "$out" | grep -q -- "$3"; then
			echo "ok   $1 shows \"$3\""
			return
		fi
		i=$((i + 1))
		sleep 3
	done
	echo "FAIL $1 never showed \"$3\". Last output:"
	echo "$out"
	exit 1
}
try list_alerts '{}' HighErrorRate
try search_logs '{"service":"cart","min_severity":"error"}' 'connection pool exhausted'
try trace_errors '{}' 'connection pool exhausted'
try service_map '{}' 'frontend'
try query_metrics '{"target":"cart","metric":"http_requests"}' 'code="503"'
try run_promql '{"expr":"max(db_connections_in_use)"}' '=2'

# An outage of one source must not stop the others.
$compose stop prometheus
try search_logs '{"service":"cart","min_severity":"error"}' 'connection pool exhausted'
try trace_errors '{}' 'connection pool exhausted'
