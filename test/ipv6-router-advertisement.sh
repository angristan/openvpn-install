#!/bin/bash
# shellcheck disable=SC1091
# SC1091: The installer path is provided by the test environment.
set -euo pipefail

INSTALLER=${1:-/opt/openvpn-install.sh}
# A dot in the name checks the sysctl key format for VLAN-style interfaces
NIC=ra0.100
CONF="/proc/sys/net/ipv6/conf/$NIC"

trap 'ip link delete "$NIC" 2>/dev/null || true' EXIT

ip link add "$NIC" type dummy
echo 0 >"$CONF/disable_ipv6"
echo 0 >"$CONF/forwarding"
ip link set "$NIC" up
# Same route the kernel adds when it accepts a Router Advertisement. The high
# metric keeps it out of the way of any real default route.
ip -6 route add default via fe80::1 dev "$NIC" proto ra metric 4096

detect() {
	bash -c 'source "$1"; ipv6RouterAdvertisementSysctl' _ "$INSTALLER"
}

check() {
	local description=$1 expected=$2 actual
	actual=$(detect)
	if [[ $actual != "$expected" ]]; then
		echo "FAIL: $description: expected '$expected', got '$actual'"
		exit 1
	fi
	echo "PASS: $description"
}

echo 1 >"$CONF/accept_ra"
check "Router Advertisements handled by the kernel are kept" "net.ipv6.conf.ra0/100.accept_ra=2"

echo 0 >"$CONF/accept_ra"
check "Router Advertisements handled by a network manager are left alone" ""

echo 1 >"$CONF/accept_ra"
echo 1 >"$CONF/forwarding"
check "Interfaces that already forward are left alone" ""
