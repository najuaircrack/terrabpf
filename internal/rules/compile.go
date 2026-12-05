package rules

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/najuaircrack/terrabpf/internal/abi"
)

type Compiled struct {
	Table      string        `json:"table"`
	Chain      string        `json:"chain"`
	Family     string        `json:"family"`
	Policy     string        `json:"policy"`
	Malformed  string        `json:"malformed"`
	Generation string        `json:"generation"`
	Entries    int           `json:"entries"`
	Rules      []PlannedRule `json:"rules"`
	Header     abi.Entry     `json:"-"`
	Matches    []abi.Entry   `json:"-"`
}

type PlannedRule struct {
	Name    string `json:"name"`
	Line    int    `json:"line"`
	Verdict string `json:"verdict"`
	Entries int    `json:"entries"`
}

func VerdictName(v uint8) string {
	switch v {
	case abi.Pass:
		return "accept"
	case abi.Drop:
		return "drop"
	default:
		return "unknown"
	}
}

func FamilyName(f uint8) string {
	switch f {
	case abi.FamilyNetdev:
		return "netdev"
	case abi.FamilyIPv4:
		return "ip"
	case abi.FamilyIPv6:
		return "ip6"
	case abi.FamilyInet:
		return "inet"
	default:
		return "unknown"
	}
}

// Compile parses and validates a complete policy without touching the kernel.
func Compile(source string) (Compiled, error) {
	p, err := parse(source)
	if err != nil {
		return Compiled{}, err
	}
	sets := make(map[string][]operand, len(p.sets))
	for _, name := range p.setOrder {
		set := p.sets[name]
		sets[name], err = parseOperands(set.items, set.kind, 0)
		if err != nil {
			return Compiled{}, fmt.Errorf("set %q: %w", name, err)
		}
	}
	out := Compiled{
		Table: p.table.text, Chain: p.chain.text, Family: FamilyName(p.family),
		Policy: VerdictName(p.verdict), Malformed: VerdictName(p.malformed),
		Rules:  make([]PlannedRule, 0, len(p.rules)),
		Header: abi.Entry{Flags: abi.Magic, Family: p.family, Verdict: p.verdict, Protocol: p.malformed},
	}
	copy(out.Header.Label[:], p.table.text)
	names := make(map[string]struct{}, len(p.rules))
	for i, r := range p.rules {
		name := r.name.text
		if name == "" {
			name = fmt.Sprintf("rule-%d", i+1)
		}
		if _, exists := names[name]; exists {
			return Compiled{}, r.start.fail("duplicate rule name %q", name)
		}
		names[name] = struct{}{}
		entries, err := expand(p, r, sets, name, len(out.Matches))
		if err != nil {
			return Compiled{}, err
		}
		out.Rules = append(out.Rules, PlannedRule{name, r.start.line, VerdictName(r.verdict), len(entries)})
		out.Matches = append(out.Matches, entries...)
	}
	out.Entries = len(out.Matches)
	out.Header.Index = uint32(out.Entries)

	h := sha256.New()
	h.Write([]byte(p.chain.text))
	h.Write([]byte{0})
	if err := binary.Write(h, binary.LittleEndian, out.Header); err != nil {
		return Compiled{}, err
	}
	if err := binary.Write(h, binary.LittleEndian, out.Matches); err != nil {
		return Compiled{}, err
	}
	digest := h.Sum(nil)
	copy(out.Header.Source[:], digest[:16])
	copy(out.Header.Dest[:], digest[16:])
	out.Generation = hex.EncodeToString(digest)
	return out, nil
}

func expand(p policy, r rule, sets map[string][]operand, name string, used int) ([]abi.Entry, error) {
	base := abi.Entry{Index: uint32(used + 1), Verdict: r.verdict}
	copy(base.Label[:], name)
	var requiredProtocol uint8
	for _, m := range r.matches {
		if m.field.family != 0 {
			if (p.family == abi.FamilyIPv4 || p.family == abi.FamilyIPv6) && p.family != m.field.family {
				return nil, m.at.fail("match conflicts with the table family")
			}
			if base.Family != 0 && base.Family != m.field.family {
				return nil, m.at.fail("rule mixes IPv4 and IPv6 match fields")
			}
			base.Family = m.field.family
		}
		if m.field.proto != 0 {
			if requiredProtocol != 0 && requiredProtocol != m.field.proto {
				return nil, m.at.fail("rule mixes incompatible transport fields")
			}
			requiredProtocol = m.field.proto
		}
	}
	if requiredProtocol != 0 {
		base.Flags |= abi.Protocol
		base.Protocol = requiredProtocol
	}
	entries := []abi.Entry{base}
	// A stable field order makes a reordering of conjunctive predicates idempotent.
	slices.SortFunc(r.matches, func(a, b match) int { return cmp.Compare(a.field.flag, b.field.flag) })
	for _, m := range r.matches {
		values, err := matchValues(m, sets, p.sets)
		if err != nil {
			return nil, err
		}
		if len(entries)*len(values) > abi.MaxRules-used {
			return nil, m.at.fail("set expansion would exceed the %d-entry chain limit", abi.MaxRules)
		}
		next := make([]abi.Entry, 0, len(entries)*len(values))
		for _, entry := range entries {
			for _, v := range values {
				if m.field.flag == abi.Protocol && requiredProtocol != 0 && v.low != uint16(requiredProtocol) {
					return nil, m.at.fail("protocol conflicts with the rule's transport fields")
				}
				setValue(&entry, m.field.flag, v)
				next = append(next, entry)
			}
		}
		entries = next
	}
	if len(entries) > abi.MaxRules-used {
		return nil, r.start.fail("chain exceeds the %d-entry limit", abi.MaxRules)
	}
	return entries, nil
}

func matchValues(m match, sets map[string][]operand, definitions map[string]namedSet) ([]operand, error) {
	if m.ref == "" {
		return parseOperands(m.items, m.field.kind, m.field.proto)
	}
	set, exists := definitions[m.ref]
	if !exists {
		return nil, m.at.fail("undefined set @%s", m.ref)
	}
	if set.kind != m.field.kind {
		return nil, m.at.fail("set @%s has the wrong type for this field", m.ref)
	}
	return sets[m.ref], nil
}

type operand struct {
	ip        [16]byte
	hw        [6]byte
	bits      uint8
	low, high uint16
}

func parseOperands(items []token, kind operandKind, proto uint8) ([]operand, error) {
	values := make([]operand, 0, len(items))
	for _, t := range items {
		v, err := parseOperand(t, kind, proto)
		if err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	slices.SortFunc(values, compareOperands)
	return slices.Compact(values), nil
}

func compareOperands(a, b operand) int {
	if order := bytes.Compare(a.ip[:], b.ip[:]); order != 0 {
		return order
	}
	if order := bytes.Compare(a.hw[:], b.hw[:]); order != 0 {
		return order
	}
	if order := cmp.Compare(a.bits, b.bits); order != 0 {
		return order
	}
	if order := cmp.Compare(a.low, b.low); order != 0 {
		return order
	}
	return cmp.Compare(a.high, b.high)
}

var protocolNames = map[string]uint16{
	"icmp": 1, "igmp": 2, "tcp": 6, "udp": 17, "gre": 47, "esp": 50,
	"ah": 51, "icmpv6": 58, "ipv6-icmp": 58, "ipv6-nonxt": 59, "sctp": 132,
}

var etherNames = map[string]uint16{"ip": 0x0800, "arp": 0x0806, "ip6": 0x86dd}

var icmpNames = map[string]uint16{
	"echo-reply": 0, "destination-unreachable": 3, "redirect": 5, "echo-request": 8,
	"time-exceeded": 11, "parameter-problem": 12,
}

var icmpv6Names = map[string]uint16{
	"destination-unreachable": 1, "packet-too-big": 2, "time-exceeded": 3,
	"parameter-problem": 4, "echo-request": 128, "echo-reply": 129,
	"nd-router-solicit": 133, "nd-router-advert": 134, "nd-neighbor-solicit": 135,
	"nd-neighbor-advert": 136, "nd-redirect": 137,
}

var fragmentNames = map[string]uint16{
	"unfragmented": abi.Unfragmented, "first": abi.FirstFragment,
	"later": abi.LaterFragment, "atomic": abi.AtomicFragment,
}

func parseOperand(t token, kind operandKind, proto uint8) (operand, error) {
	var v operand
	switch kind {
	case ipv4, ipv6:
		prefix, err := readPrefix(t.text)
		if err != nil || prefix.Addr().Is4In6() || prefix.Addr().Is4() != (kind == ipv4) {
			return v, t.fail("invalid address or prefix for this family: %s", describe(t))
		}
		v.bits = uint8(prefix.Bits())
		if kind == ipv4 {
			ip := prefix.Addr().As4()
			copy(v.ip[:], ip[:])
		} else {
			v.ip = prefix.Addr().As16()
		}
	case mac:
		hw, err := net.ParseMAC(t.text)
		if err != nil || len(hw) != len(v.hw) {
			return v, t.fail("invalid 48-bit MAC address %s", describe(t))
		}
		copy(v.hw[:], hw)
	case service:
		low, high, isRange := strings.Cut(t.text, "-")
		var err error
		v.low, err = namedNumber(token{low, t.line, t.col}, nil, 65535)
		if err != nil {
			return v, err
		}
		v.high = v.low
		if isRange {
			v.high, err = namedNumber(token{high, t.line, t.col + len(low) + 1}, nil, 65535)
			if err != nil {
				return v, err
			}
			if v.low > v.high {
				return v, t.fail("descending port range %s", describe(t))
			}
		}
	case fragment:
		n, ok := fragmentNames[t.text]
		if !ok {
			return v, t.fail("expected unfragmented, first, later or atomic")
		}
		v.low = n
	default:
		names, max := operandNumbers(kind, proto)
		var err error
		v.low, err = namedNumber(t, names, max)
		if err != nil {
			return v, err
		}
	}
	return v, nil
}

func readPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid address %q", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func operandNumbers(kind operandKind, proto uint8) (map[string]uint16, uint16) {
	switch kind {
	case ether:
		return etherNames, 65535
	case protocol:
		return protocolNames, 255
	case icmp:
		if proto == 58 {
			return icmpv6Names, 255
		}
		return icmpNames, 255
	default:
		return nil, 4095
	}
}

func namedNumber(t token, names map[string]uint16, max uint16) (uint16, error) {
	if v, ok := names[t.text]; ok {
		return v, nil
	}
	base, digits := 10, t.text
	if strings.HasPrefix(digits, "0x") {
		base, digits = 16, digits[2:]
	}
	n, err := strconv.ParseUint(digits, base, 16)
	if err != nil || n > uint64(max) {
		return 0, t.fail("invalid value %s (expected a number from 0 through %d or a supported name)", describe(t), max)
	}
	return uint16(n), nil
}

func setValue(entry *abi.Entry, flag uint32, v operand) {
	entry.Flags |= flag
	switch flag {
	case abi.SourceIP:
		entry.Source, entry.SourceBits = v.ip, v.bits
	case abi.DestIP:
		entry.Dest, entry.DestBits = v.ip, v.bits
	case abi.SourceMAC:
		entry.SourceHW = v.hw
	case abi.DestMAC:
		entry.DestHW = v.hw
	case abi.SourcePort:
		entry.SourceLow, entry.SourceHigh = v.low, v.high
	case abi.DestPort:
		entry.DestLow, entry.DestHigh = v.low, v.high
	case abi.EtherType:
		entry.Ether = v.low
	case abi.VLAN:
		entry.VLAN = v.low
	case abi.Protocol:
		entry.Protocol = uint8(v.low)
	case abi.ICMPType:
		entry.ICMP = uint8(v.low)
	case abi.Fragment:
		entry.Fragment = uint8(v.low)
	}
}
