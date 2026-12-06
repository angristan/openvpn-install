#!/bin/bash
# shellcheck disable=SC1090,SC2034
# SC1090: The installer path is provided by the test environment.
# SC2034: PROTOCOL, PORT and LOG_FILE are used by the sourced installer.
INSTALLER=${1:-/opt/openvpn-install.sh}
NETNS=openvpn-drop-test

# Run in a separate network namespace so the drop policies can't affect the
# container's own traffic
if [[ -z ${IN_TEST_NETNS:-} ]]; then
	set -euo pipefail
	ip netns add "$NETNS"
	trap 'ip netns delete "$NETNS"' EXIT
	IN_TEST_NETNS=1 ip netns exec "$NETNS" "$0" "$INSTALLER"
	exit
fi

LOG_FILE=""
PROTOCOL=udp
PORT=1194
# The installer does not support set -u while it is sourced
source "$INSTALLER"
set -euo pipefail

nft -f - <<'EOF'
table inet filter {
	chain input { type filter hook input priority 0; policy drop; }
	chain forward { type filter hook forward priority 0; policy accept; }
}
table ip filter {
	chain FORWARD { type filter hook forward priority 0; policy drop; }
}
table inet openvpn {
	chain input { type filter hook input priority 0; policy drop; }
}
EOF

expected="inet filter input input
ip filter FORWARD forward"
actual=$(nftablesDropChains)
if [[ $actual != "$expected" ]]; then
	echo "FAIL: nftablesDropChains: expected '$expected', got '$actual'"
	exit 1
fi
echo "PASS: nftablesDropChains finds drop policies outside the OpenVPN tables"

warning=$(warnAboutNftablesDropChains 2>&1)
for rule in \
	'nft insert rule inet filter input udp dport 1194 accept' \
	'nft insert rule ip filter FORWARD iifname "tun*" accept'; do
	if [[ $warning != *"$rule"* ]]; then
		echo "FAIL: warning does not suggest: $rule"
		echo "$warning"
		exit 1
	fi
done
echo "PASS: warning suggests the rules to add to those chains"
