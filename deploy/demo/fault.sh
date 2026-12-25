#!/bin/sh
# Changes the shop's configuration, as a person would: with a commit.
set -eu
cd /config
commit() {
	git -c safe.directory=/config -c user.name="$1" -c user.email=dev@example.com commit -qam "$2"
	git -c safe.directory=/config log -1 --format='%h %s'
}
case "${1:-}" in
init)
	[ -d .git ] && exit 0
	git init -q .
	printf 'DB_POOL_SIZE=50\nAD_MATCHER=words\nLOG_LEVEL=info\n' >shop.env
	git -c safe.directory=/config add shop.env
	commit "Asha" "Add shop settings"
	;;
pool) # cart runs out of database connections
	sed -i 's/^DB_POOL_SIZE=.*/DB_POOL_SIZE=2/' shop.env
	commit "Ravi" "Tidy up cart settings"
	;;
cpu) # ads burns CPU
	sed -i 's/^AD_MATCHER=.*/AD_MATCHER=phrases/' shop.env
	commit "Mei" "Better ad matching"
	;;
harmless) # a change that breaks nothing
	sed -i 's/^LOG_LEVEL=.*/LOG_LEVEL=debug/' shop.env
	commit "Asha" "More detailed logs"
	;;
fix)
	printf 'DB_POOL_SIZE=50\nAD_MATCHER=words\nLOG_LEVEL=info\n' >shop.env
	commit "Asha" "Restore shop settings"
	;;
*)
	echo "usage: fault.sh pool|cpu|harmless|fix" >&2
	exit 2
	;;
esac
