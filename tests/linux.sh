#!/usr/bin/env bash
set -euo pipefail

if (( EUID != 0 )); then
    echo "Run the integration test as root after make all." >&2
    exit 1
fi
if [[ ${1:-} != --isolated ]]; then
    exec unshare --mount --propagation private bash "$0" --isolated
fi

cd "$(dirname "$0")/.."
cli=$PWD/build/terrabpf
object=$PWD/build/terrabpf.bpf.o
[[ -x $cli && -f $object ]]
for command in ip ping bpftool jq python3 nsenter; do
    command -v "$command" >/dev/null
done

# A fresh bpffs and two namespaces keep test state and traffic in this lab.
mount -t bpf bpf /sys/fs/bpf
tmp=$(mktemp -d)
rx="terra-rx-$$"
tx="terra-tx-$$"
cleanup() {
    local code=$?
    set +e
    if (( code != 0 )); then
        ip -n "$rx" -details link show
        ip netns exec "$rx" bpftool net show
    fi
    ip netns del "$rx" 2>/dev/null
    ip netns del "$tx" 2>/dev/null
    rm -f "$tmp/"*.terra "$tmp/"*.frame "$tmp/"*.json
    rmdir "$tmp"
    return "$code"
}
trap cleanup EXIT

ip netns add "$rx"
ip netns add "$tx"
ip -n "$rx" link add tb_rx type veth peer name tb_tx netns "$tx"
ip -n "$rx" addr add 192.0.2.1/30 dev tb_rx
ip -n "$rx" addr add 2001:db8:42::1/64 dev tb_rx nodad
ip -n "$tx" addr add 192.0.2.2/30 dev tb_tx
ip -n "$tx" addr add 2001:db8:42::2/64 dev tb_tx nodad
ip -n "$rx" link set tb_rx up
ip -n "$tx" link set tb_tx up

rx_exec() { nsenter --net="/run/netns/$rx" -- "$@"; }
terra() { rx_exec "$cli" "$@"; }
probe4() { ip netns exec "$tx" ping -n -c 1 -W 1 192.0.2.1 >/dev/null; }
probe6() { ip netns exec "$tx" ping -6 -n -c 1 -W 2 2001:db8:42::1 >/dev/null; }
expect_failure() {
    if "$@"; then
        echo "Expected failure from $1" >&2
        return 1
    fi
}

cat >"$tmp/allow.terra" <<'EOF'
table netdev lab {
    set endpoints {
        type ipv4_addr;
        elements = { 192.0.2.0/24, 198.51.100.64/26 };
    }
    chain ingress {
        type filter hook ingress priority 0;
        policy accept;
        name deny-udp ip saddr @endpoints udp dport { 5000-5100, 5353 } drop;
        name deny-v6 ip6 saddr 2001:db8:42::/48 udp dport 5353 drop;
        name deny-vlan vlan id 17 ether type arp drop;
        name count-echo icmp type echo-request accept;
    }
}
EOF

cat >"$tmp/drop.terra" <<'EOF'
table inet lab {
    chain ingress {
        type filter hook ingress priority 0;
        policy accept;
        name deny-echo icmp type echo-request drop;
    }
}
EOF

printf 'invalid\n' >"$tmp/bad.terra"
probe4
allow=$(terra load --dev tb_rx --mode generic --object "$object" --expect none --json "$tmp/allow.terra")
gen=$(jq -er .generation <<<"$allow")
prog=$(jq -er .program_id <<<"$allow")
link=$(jq -er .link_id <<<"$allow")
terra status --dev tb_rx --json | jq -e --arg gen "$gen" '.attached and .generation == $gen and .mode == "generic"'
probe4
probe6

python3 - "$tmp" <<'PY'
from pathlib import Path
import ipaddress
import struct
import sys

root = Path(sys.argv[1])
eth = b"\0" * 12 + bytes.fromhex("0800")
ip = bytearray(20)
ip[0] = 0x45
ip[2:4] = struct.pack("!H", 28)
ip[8:10] = b"\x40\x11"
ip[12:16] = ipaddress.IPv4Address("198.51.100.87").packed
ip[16:20] = ipaddress.IPv4Address("192.0.2.1").packed
udp = struct.pack("!HHHH", 12345, 5353, 8, 0)
(root / "drop.frame").write_bytes(eth + ip + udp)
ip[6:8] = struct.pack("!H", 1)
(root / "fragment.frame").write_bytes(eth + ip + udp)
ip[6:8] = b"\0\0"
ip[2:4] = struct.pack("!H", 20)
(root / "malformed.frame").write_bytes(eth + ip + udp)

ip[0] = 0x46
ip[2:4] = struct.pack("!H", 32)
ip[6:8] = struct.pack("!H", 0x2000)
first_udp = struct.pack("!HHHH", 12345, 5353, 24, 0)
(root / "options-first.frame").write_bytes(eth + ip + b"\x01\x01\x00\x00" + first_udp)

ip6 = bytearray(40)
ip6[0] = 0x60
ip6[4:8] = struct.pack("!HBB", 16, 60, 64)
ip6[8:24] = ipaddress.IPv6Address("2001:db8:42::2").packed
ip6[24:40] = ipaddress.IPv6Address("2001:db8:42::1").packed
ipv6_eth = b"\0" * 12 + bytes.fromhex("86dd")
options = b"\x11\0" + b"\0" * 6
(root / "v6-options.frame").write_bytes(ipv6_eth + ip6 + options + udp)
ip6[4:6] = struct.pack("!H", 8)
(root / "v6-malformed.frame").write_bytes(ipv6_eth + ip6 + options + udp)

tags = struct.pack("!HHHHH", 0x88a8, 0xe011, 0x8100, 91, 0x0806)
arp_frame = b"\0" * 12 + tags + b"\0" * 42
(root / "tagged.frame").write_bytes(arp_frame)
PY

run_frame() {
    bpftool -j prog run id "$prog" data_in "$tmp/$1.frame" | jq -e --argjson result "$2" '.retval == $result'
}
run_frame drop 1
run_frame fragment 2
run_frame malformed 1
run_frame options-first 1
run_frame v6-options 1
run_frame v6-malformed 1
run_frame tagged 1
terra stats --dev tb_rx --json | jq -e '
    any(.counters[]; .name == "count-echo" and .packets > 0) and
    any(.counters[]; .name == "deny-udp" and .packets == 2 and .bytes == 88) and
    any(.counters[]; .name == "deny-v6" and .packets == 1 and .bytes == 70) and
    any(.counters[]; .name == "deny-vlan" and .packets == 1 and .bytes == 64) and
    any(.counters[]; .kind == "malformed" and .packets >= 2)'

terra load --dev tb_rx --expect "$gen" "$tmp/allow.terra"
terra stats --dev tb_rx --json | jq -e 'any(.counters[]; .name == "count-echo" and .packets > 0)'
expect_failure terra load --dev tb_rx "$tmp/bad.terra"
expect_failure terra load --dev tb_rx --expect none "$tmp/drop.terra"
expect_failure terra load --dev tb_rx --mode native "$tmp/drop.terra"
terra status --dev tb_rx --json | jq -e --arg gen "$gen" '.generation == $gen'
probe4

drop=$(terra load --dev tb_rx --expect "$gen" --json "$tmp/drop.terra")
next=$(jq -er .generation <<<"$drop")
[[ $next != "$gen" ]]
jq -e --argjson prog "$prog" --argjson link "$link" '.program_id == $prog and .link_id == $link' <<<"$drop"
expect_failure probe4
probe6
terra stats --dev tb_rx --json | jq -e 'any(.counters[]; .name == "deny-echo" and .packets > 0)'

# Both writers expect the same generation. Exactly one can publish its change.
terra load --dev tb_rx --expect "$next" "$tmp/allow.terra" >"$tmp/writer-a.json" 2>&1 &
a=$!
sed 's/name deny-echo/name another-rule/' "$tmp/drop.terra" >"$tmp/another.terra"
terra load --dev tb_rx --expect "$next" "$tmp/another.terra" >"$tmp/writer-b.json" 2>&1 &
b=$!
success=0
if wait "$a"; then success=$((success + 1)); fi
if wait "$b"; then success=$((success + 1)); fi
if (( success != 1 )); then
    cat "$tmp/writer-a.json" "$tmp/writer-b.json" >&2
    exit 1
fi
terra status --dev tb_rx --json | jq -e --arg gen "$next" --argjson link "$link"     '.generation != $gen and .link_id == $link'

# An unowned program may use the same device. Terrabpf must leave it attached.
bpftool prog pin id "$prog" /sys/fs/bpf/foreign_program
terra detach --dev tb_rx
terra detach --dev tb_rx
terra status --dev tb_rx --json | jq -e '.attached == false'
probe4
rx_exec ip link set dev tb_rx xdpgeneric pinned /sys/fs/bpf/foreign_program
expect_failure terra load --dev tb_rx --mode generic --object "$object" "$tmp/allow.terra"
terra detach --dev tb_rx
ip netns exec "$rx" bpftool -j net show dev tb_rx | jq -e --argjson prog "$prog"     'any(.[] | .xdp[]; .id == $prog)'
ip -n "$rx" link set dev tb_rx xdpgeneric off

terra load --dev tb_rx --mode native --object "$object" --json "$tmp/allow.terra" | jq -e '.mode == "native"'
probe4
terra detach --dev tb_rx
echo "Linux XDP integration passed"
