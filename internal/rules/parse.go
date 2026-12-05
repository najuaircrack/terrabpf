package rules

import (
	"fmt"
	"strings"

	"github.com/najuaircrack/terrabpf/internal/abi"
)

const MaxSource = 256 * 1024

type token struct {
	text      string
	line, col int
}

func (t token) fail(format string, args ...any) error {
	return fmt.Errorf("%d:%d: %s", t.line, t.col, fmt.Sprintf(format, args...))
}

func lex(source string) []token {
	var tokens []token
	line, col := 1, 1
	for i := 0; i < len(source); {
		start := i
		switch source[i] {
		case '\n':
			line, col = line+1, 1
			i++
			continue
		case ' ', '\r', '\t':
			col++
			i++
			continue
		case '#':
			for i < len(source) && source[i] != '\n' {
				i++
				col++
			}
			continue
		case '{', '}', ';', ',', '=':
			i++
		default:
			for i < len(source) && !strings.ContainsRune(" \t\r\n{};,=#", rune(source[i])) {
				i++
			}
		}
		tokens = append(tokens, token{source[start:i], line, col})
		col += i - start
	}
	return append(tokens, token{"", line, col})
}

type parser struct {
	tokens []token
	pos    int
}

func (p *parser) peek() token { return p.tokens[p.pos] }

func (p *parser) take() token {
	t := p.peek()
	if t.text != "" {
		p.pos++
	}
	return t
}

func (p *parser) expect(want string) error {
	t := p.take()
	if t.text != want {
		return t.fail("expected %q, found %s", want, describe(t))
	}
	return nil
}

func describe(t token) string {
	if t.text == "" {
		return "end of file"
	}
	if len(t.text) > 48 {
		return fmt.Sprintf("%q…", t.text[:48])
	}
	return fmt.Sprintf("%q", t.text)
}

func (p *parser) maybe(text string) bool {
	if p.peek().text != text {
		return false
	}
	p.take()
	return true
}

func (p *parser) sequence(words ...string) error {
	for _, word := range words {
		if err := p.expect(word); err != nil {
			return err
		}
	}
	return nil
}

func identifier(t token) error {
	if len(t.text) == 0 || len(t.text) >= abi.LabelSize {
		return t.fail("expected a name of 1 to %d ASCII characters", abi.LabelSize-1)
	}
	for i, c := range []byte(t.text) {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !letter && c != '_' && !(i > 0 && (c == '-' || c >= '0' && c <= '9')) {
			return t.fail("invalid name %s", describe(t))
		}
	}
	return nil
}

type policy struct {
	family, verdict, malformed uint8
	table, chain               token
	sets                       map[string]namedSet
	setOrder                   []string
	rules                      []rule
}

type namedSet struct {
	kind  operandKind
	items []token
}

type rule struct {
	start   token
	name    token
	matches []match
	verdict uint8
}

type field struct {
	flag          uint32
	family, proto uint8
	kind          operandKind
}

type operandKind uint8

const (
	number operandKind = iota
	ipv4
	ipv6
	service
	mac
	ether
	protocol
	icmp
	fragment
)

var fields = map[string]field{
	"ether saddr":   {abi.SourceMAC, 0, 0, mac},
	"ether daddr":   {abi.DestMAC, 0, 0, mac},
	"ether type":    {abi.EtherType, 0, 0, ether},
	"vlan id":       {abi.VLAN, 0, 0, number},
	"ip saddr":      {abi.SourceIP, abi.FamilyIPv4, 0, ipv4},
	"ip daddr":      {abi.DestIP, abi.FamilyIPv4, 0, ipv4},
	"ip protocol":   {abi.Protocol, abi.FamilyIPv4, 0, protocol},
	"ip6 saddr":     {abi.SourceIP, abi.FamilyIPv6, 0, ipv6},
	"ip6 daddr":     {abi.DestIP, abi.FamilyIPv6, 0, ipv6},
	"meta l4proto":  {abi.Protocol, 0, 0, protocol},
	"meta fragment": {abi.Fragment, 0, 0, fragment},
	"tcp sport":     {abi.SourcePort, 0, 6, service},
	"tcp dport":     {abi.DestPort, 0, 6, service},
	"udp sport":     {abi.SourcePort, 0, 17, service},
	"udp dport":     {abi.DestPort, 0, 17, service},
	"icmp type":     {abi.ICMPType, abi.FamilyIPv4, 1, icmp},
	"icmpv6 type":   {abi.ICMPType, abi.FamilyIPv6, 58, icmp},
}

type match struct {
	at    token
	field field
	items []token
	ref   string
}

func parse(source string) (policy, error) {
	var result policy
	if len(source) > MaxSource {
		return result, fmt.Errorf("rules source exceeds %d bytes", MaxSource)
	}
	p := parser{tokens: lex(strings.TrimPrefix(source, "\uFEFF"))}
	if err := p.expect("table"); err != nil {
		return result, err
	}
	t := p.take()
	switch t.text {
	case "netdev":
		result.family = abi.FamilyNetdev
	case "inet":
		result.family = abi.FamilyInet
	case "ip":
		result.family = abi.FamilyIPv4
	case "ip6":
		result.family = abi.FamilyIPv6
	default:
		return result, t.fail("expected table family netdev, inet, ip or ip6")
	}
	result.table = p.take()
	if err := identifier(result.table); err != nil {
		return result, err
	}
	if err := p.expect("{"); err != nil {
		return result, err
	}
	result.sets = make(map[string]namedSet)
	for !p.maybe("}") {
		t := p.take()
		switch t.text {
		case "set":
			name, set, err := p.readSet()
			if err != nil {
				return result, err
			}
			if _, exists := result.sets[name.text]; exists {
				return result, name.fail("duplicate set %q", name.text)
			}
			result.sets[name.text] = set
			result.setOrder = append(result.setOrder, name.text)
		case "chain":
			if result.chain.text != "" {
				return result, t.fail("only one ingress chain is supported")
			}
			if err := p.readChain(&result); err != nil {
				return result, err
			}
		default:
			return result, t.fail("expected set, chain or closing brace, found %s", describe(t))
		}
		p.maybe(";")
	}
	if result.chain.text == "" {
		return result, result.table.fail("table requires an ingress chain")
	}
	p.maybe(";")
	if t := p.peek(); t.text != "" {
		return result, t.fail("expected end of file, found %s", describe(t))
	}
	return result, nil
}

func (p *parser) readSet() (token, namedSet, error) {
	name := p.take()
	var set namedSet
	if err := identifier(name); err != nil {
		return name, set, err
	}
	if err := p.sequence("{", "type"); err != nil {
		return name, set, err
	}
	t := p.take()
	switch t.text {
	case "ipv4_addr":
		set.kind = ipv4
	case "ipv6_addr":
		set.kind = ipv6
	case "inet_service":
		set.kind = service
	default:
		return name, set, t.fail("expected set type ipv4_addr, ipv6_addr or inet_service")
	}
	if err := p.sequence(";", "elements", "=", "{"); err != nil {
		return name, set, err
	}
	var err error
	set.items, err = p.readItems()
	if err != nil {
		return name, set, err
	}
	p.maybe(";")
	return name, set, p.expect("}")
}

func (p *parser) readItems() ([]token, error) {
	var items []token
	for {
		t := p.take()
		if t.text == "" || strings.Contains("{};,=", t.text) {
			return nil, t.fail("expected a set element, found %s", describe(t))
		}
		items = append(items, t)
		if len(items) > abi.MaxRules {
			return nil, t.fail("a set supports at most %d elements", abi.MaxRules)
		}
		if !p.maybe(",") {
			return items, p.expect("}")
		}
		if p.maybe("}") {
			return items, nil
		}
	}
}

func (p *parser) readChain(result *policy) error {
	result.chain = p.take()
	if err := identifier(result.chain); err != nil {
		return err
	}
	if err := p.sequence("{", "type", "filter", "hook", "ingress", "priority", "0", ";", "policy"); err != nil {
		return err
	}
	var err error
	result.verdict, err = p.readVerdict()
	if err != nil {
		return err
	}
	if err = p.expect(";"); err != nil {
		return err
	}
	result.malformed = abi.Drop
	if p.maybe("malformed") {
		result.malformed, err = p.readVerdict()
		if err != nil {
			return err
		}
		if err = p.expect(";"); err != nil {
			return err
		}
	}
	for !p.maybe("}") {
		if len(result.rules) == abi.MaxRules {
			return p.peek().fail("a chain supports at most %d rules", abi.MaxRules)
		}
		r, err := p.readRule()
		if err != nil {
			return err
		}
		result.rules = append(result.rules, r)
	}
	return nil
}

func (p *parser) readVerdict() (uint8, error) {
	t := p.take()
	switch t.text {
	case "accept":
		return abi.Pass, nil
	case "drop":
		return abi.Drop, nil
	default:
		return 0, t.fail("expected accept or drop, found %s", describe(t))
	}
}

func (p *parser) readRule() (rule, error) {
	r := rule{start: p.peek()}
	if p.maybe("name") {
		r.name = p.take()
		if err := identifier(r.name); err != nil {
			return r, err
		}
	}
	var used uint32
	for {
		t := p.peek()
		if t.text == "accept" || t.text == "drop" || t.text == "counter" {
			p.maybe("counter")
			var err error
			r.verdict, err = p.readVerdict()
			if err != nil {
				return r, err
			}
			return r, p.expect(";")
		}
		p.take()
		key := t.text + " " + p.peek().text
		f, ok := fields[key]
		if !ok {
			return r, t.fail("expected a supported match or verdict, found %s", describe(t))
		}
		if used&f.flag != 0 {
			return r, t.fail("duplicate match field %q", key)
		}
		used |= f.flag
		p.take()
		m := match{at: t, field: f}
		if p.maybe("{") {
			var err error
			m.items, err = p.readItems()
			if err != nil {
				return r, err
			}
		} else {
			value := p.take()
			if strings.HasPrefix(value.text, "@") {
				ref := token{value.text[1:], value.line, value.col + 1}
				if err := identifier(ref); err != nil {
					return r, err
				}
				m.ref = ref.text
			} else {
				m.items = []token{value}
			}
		}
		r.matches = append(r.matches, m)
	}
}
