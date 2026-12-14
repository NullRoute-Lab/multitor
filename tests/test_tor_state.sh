#!/usr/bin/env bash
# Disposable, network-disabled, empty container only.
set -euo pipefail
[[ -e /.dockerenv && "$EUID" == 0 && ! -e /var/lib/multitor ]]
[[ ! -e /sys/class/net/eth0 && ! -e templates/tor ]] || exit 1
mkdir templates/tor
printf 'RunAsDaemon 1\nDisableNetwork 1\n' > templates/tor/a.cfg
printf 'RunAsDaemon 1\nDisableNetwork 1\nMaxCircuitDirtiness 1200\n' > templates/tor/b.cfg
export TOR_TEMPLATE_OFFSET=1
start() {
  multitor --init 2 --user root --socks-port 9000 --control-port 9900 --proxy custom_lb > /tmp/launcher
  [[ -s /run/multitor-ready && ! -e /run/multitor-ready.tmp ]]
  [[ "$(find /var/lib/multitor -name '*.pid' | wc -l)" -eq 2 ]]
  ! grep -q 'Control password' /tmp/launcher
}
start
data=/var/lib/multitor/9000
grep -q '^# MultiTor template b.cfg' "$data/9000.torrc"
multitor --show-id --socks-port all
multitor --new-id --socks-port 9000
printf 'guard-state-fixture\n' >"$data/sentinel"
reload() {
  local status=0
  python3 lib/reload_idle.py 9000 "$1" || status=$?
  [[ "$status" == "$2" ]]
}
reload b.cfg 3
reload a.cfg 0
grep -q '^# MultiTor template a.cfg' "$data/9000.torrc"
echo 'InvalidOption 1' > templates/tor/a.cfg
reload a.cfg 1
grep -q InvalidOption "$data/9000.torrc" && exit 1
cp templates/tor/b.cfg templates/tor/a.cfg
multitor --kill --user root
[[ -s "$data/state" && -s "$data/sentinel" ]]
pidof tor && exit 1
echo 12345 > "$data/9000.pid"
start
[[ "$(cat "$data/9000.pid")" != 12345 && -s "$data/sentinel" ]]
multitor --kill --user root
[[ -s "$data/state" && -s "$data/sentinel" ]]
