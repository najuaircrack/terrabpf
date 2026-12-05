package rules

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/najuaircrack/terrabpf/internal/abi"
)

func policyText(family, body string) string {
	return "table " + family + " test { chain ingress { type filter hook ingress priority 0; policy accept;" + body + " }} "
}

func TestCompileAndShareCounter(t *testing.T) {
	p, err := Compile(`
table netdev test {
  set ports { type inet_service; elements = { 20-25, 80, 80 }; }
  chain ingress {
    type filter hook ingress priority 0; policy drop; malformed accept;
    name allow ip saddr { 192.0.2.8/24, 192.0.2.77/24, 198.51.100.4 }
      tcp dport @ports counter accept;
    name arp ether type arp accept;
  }
}`)
	if err != nil {
		t.Fatal(err)
	}
	if p.Entries != 5 || p.Header.Index != 5 || p.Header.Protocol != abi.Pass || p.Header.Verdict != abi.Drop {
		t.Fatalf("unexpected compilation: %+v", p)
	}
	first := p.Matches[0]
	if first.Flags != abi.Protocol|abi.DestPort|abi.SourceIP || first.Protocol != 6 ||
		first.Source != [16]byte{192, 0, 2, 0} || first.SourceBits != 24 ||
		first.DestLow != 20 || first.DestHigh != 25 || first.Family != abi.FamilyIPv4 {
		t.Fatalf("unexpected first entry: %+v", first)
	}
	for i, record := range p.Matches {
		want := uint32(1)
		if i == 4 {
			want = 5
		}
		if record.Index != want {
			t.Fatalf("entry %d has counter key %d, want %d", i, record.Index, want)
		}
	}
	if binary.Size(p.Header) != abi.EntrySize || len(p.Generation) != 64 {
		t.Fatal("ABI size or generation length changed")
	}
}

func TestDeterministicGeneration(t *testing.T) {
	a := "name test ip6 saddr 2001:db8::cafe/48 udp dport { 5353, 53 } counter drop;"
	b := "# This comment can be edited\nname test udp dport { 53, 5353, 53 } ip6 saddr 2001:db8::/48 drop;"
	p, err := Compile(policyText("inet", a))
	if err != nil {
		t.Fatal(err)
	}
	q, err := Compile(policyText("inet", b))
	if err != nil {
		t.Fatal(err)
	}
	if p.Generation != q.Generation {
		t.Fatalf("%s != %s", p.Generation, q.Generation)
	}
	r, err := Compile(policyText("inet", b+"accept;"))
	if err != nil || r.Generation == p.Generation {
		t.Fatalf("adding a rule should change generation: %s %v", r.Generation, err)
	}
}

func TestInvalidRules(t *testing.T) {
	tests := []struct{ family, body, want string }{
		{"inet", "tcp dport { } drop;", "expected a set element"},
		{"inet", "tcp dport 70000 drop;", "invalid value"},
		{"inet", "udp sport 100-9 accept;", "descending port range"},
		{"inet", "ip saddr 2001:db8::1 drop;", "invalid address"},
		{"inet", "ip6 saddr fe80::1%lo drop;", "invalid address"},
		{"ip6", "ip saddr 192.0.2.1 drop;", "conflicts with the table"},
		{"inet", "ip saddr 192.0.2.1 ip6 daddr ::1 drop;", "mixes IPv4 and IPv6"},
		{"inet", "tcp sport 3 udp dport 4 drop;", "incompatible transport"},
		{"inet", "tcp dport 80 meta l4proto udp drop;", "protocol conflicts"},
		{"inet", "tcp dport 80 tcp dport 443 drop;", "duplicate match"},
		{"inet", "ip saddr @missing drop;", "undefined set"},
		{"inet", "name rule-2 accept; drop;", "duplicate rule name"},
		{"inet", "ct state established accept;", "expected a supported match"},
		{"inet", "tcp dport 80 drop", "expected \";\""},
		{"inet", "name", "invalid name"},
		{"inet", "accept;", ""},
	}
	for _, tt := range tests {
		t.Run(tt.body, func(t *testing.T) {
			_, err := Compile(policyText(tt.family, tt.body))
			if tt.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "1:") || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want a source error containing %q", err, tt.want)
			}
		})
	}
}

func TestBounds(t *testing.T) {
	var ports []string
	for i := 1; i <= abi.MaxRules; i++ {
		ports = append(ports, fmt.Sprint(i))
	}
	source := "udp dport {" + strings.Join(ports, ",") + "} drop;"
	p, err := Compile(policyText("netdev", source))
	if err != nil || p.Entries != abi.MaxRules {
		t.Fatalf("boundary compile: %d %v", p.Entries, err)
	}
	_, err = Compile(policyText("netdev", source+"accept;"))
	if err == nil || !strings.Contains(err.Error(), "64-entry") {
		t.Fatalf("oversized rules: %v", err)
	}
	_, err = Compile(strings.Repeat(" ", MaxSource+1))
	if err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("oversized source: %v", err)
	}
}

func FuzzCompile(f *testing.F) {
	f.Add(policyText("inet", "name deny ip saddr 192.0.2.1 drop;"))
	f.Add(policyText("netdev", "meta l4proto { tcp,udp } drop;"))
	f.Add("")
	f.Fuzz(func(t *testing.T, source string) {
		p, err := Compile(source)
		if err != nil {
			return
		}
		if p.Entries > abi.MaxRules || len(p.Matches) != p.Entries || p.Entries < len(p.Rules) ||
			int(p.Header.Index) != p.Entries || p.Header.Flags != abi.Magic {
			t.Fatalf("invalid compiler output: %+v", p)
		}
	})
}
