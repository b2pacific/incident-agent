#!/bin/sh
# Checks the Kubernetes source against a real API server (k3s in Docker), with
# the role from kubernetes.yaml. Uses no model.
set -eu
cd "$(dirname "$0")/.."
name=incident-agent-k3s
tmp=$(mktemp -d)
trap 'docker rm -fv $name >/dev/null 2>&1; rm -r "$tmp"' EXIT
k() { docker exec -i $name kubectl "$@"; }

go build -o bin/incident-agent ./cmd/incident-agent
docker run -d --name $name --privileged --memory 1500m -p 127.0.0.1:16443:6443 rancher/k3s:v1.37.4-k3s1 \
	server --disable traefik,metrics-server,local-storage --tls-san 127.0.0.1 >/dev/null
i=0
until k get serviceaccount default >/dev/null 2>&1; do
	i=$((i + 1))
	[ $i -lt 60 ] || { docker logs --tail 20 $name; exit 1; }
	sleep 2
done

k apply -f - <deploy/kubernetes.yaml >/dev/null
k create namespace shop >/dev/null
k -n shop create configmap cart-config --from-literal=DB_POOL_SIZE=50 >/dev/null
k -n shop create secret generic cart-db --from-literal=password=correct-horse >/dev/null
k -n shop create deployment cart --image=registry.invalid/cart:v2 >/dev/null

{
	echo "apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: 'https://127.0.0.1:16443', certificate-authority-data: $(docker exec $name base64 -w0 /var/lib/rancher/k3s/server/tls/server-ca.crt)}}]
users: [{name: u, user: {token: $(k -n incident-agent create token incident-agent)}}]
contexts: [{name: x, context: {cluster: c, user: u}}]
current-context: x"
} >"$tmp/kubeconfig"
echo "kubernetes: {kubeconfig: $tmp/kubeconfig}" >"$tmp/config.yaml"

fail() { echo "FAIL $1"; exit 1; }
try() { # NAME JSON TEXT
	out=$(./bin/incident-agent tool -config "$tmp/config.yaml" "$1" "$2" 2>&1) || true
	echo "$out" | grep -q -- "$3" || { echo "$out"; fail "$1 does not show \"$3\""; }
	echo "ok   $1 shows \"$3\""
}
sleep 62 # writes in the first minute count as part of creating an object
k -n shop patch configmap cart-config -p '{"data":{"DB_POOL_SIZE":"2"}}' >/dev/null
revision() { # waits until the rollout has begun
	k -n shop wait deployment cart --for=jsonpath='{.metadata.annotations.deployment\.kubernetes\.io/revision}'="$1" --timeout=30s >/dev/null
}
k -n shop set env deployment cart DB_PASSWORD=correct-horse >/dev/null
revision 2
k -n shop set image deployment cart cart=registry.invalid/cart:v3 >/dev/null
revision 3
k -n shop rollout undo deployment cart --to-revision=1 >/dev/null
revision 4
try list_objects '{"namespace":"shop"}' Deployment
try object_changes '{"namespace":"shop"}' 'WRITTEN shop/ConfigMap/cart-config by kubectl-patch, fields: data.DB_POOL_SIZE'
try object_changes '{"kind":"Deployment","name":"cart"}' 'ROLLOUT shop/Deployment/cart revision 2 -> 3'
try object_changes '{"kind":"Deployment","name":"cart"}' 'containers\[cart\].image: registry.invalid/cart:v2 -> registry.invalid/cart:v3'
try object_changes '{"kind":"Deployment","name":"cart"}' 'revision 3 -> 4, .*going back to the template of revision 1'
if echo "$out" | grep -q correct-horse; then fail "object_changes shows a password"; fi
echo "ok   object_changes hides the password"
try search_events '{"namespace":"shop","warnings_only":true}' registry.invalid
try get_object '{"entity":"shop/ConfigMap/cart-config"}' 'DB_POOL_SIZE: 2'
try list_objects '{"kind":"Secret"}' 'No '
k auth can-i list pods --as system:serviceaccount:incident-agent:incident-agent -n shop >/dev/null || fail "the role does not allow: list pods"
for verb in 'get secrets' 'list secrets' 'delete pods' 'create pods' 'patch deployments' 'create pods/exec'; do
	# shellcheck disable=SC2086
	if k auth can-i $verb --as system:serviceaccount:incident-agent:incident-agent -n shop >/dev/null 2>&1; then
		fail "the role allows: $verb"
	fi
	echo "ok   the role forbids: $verb"
done
