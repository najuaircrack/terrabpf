package abi

const (
	Magic     = 0x54420101
	MaxRules  = 64
	PolicyKey = MaxRules + 1
	BadKey    = MaxRules + 2
	BypassKey = MaxRules + 3
	Entries   = MaxRules + 4
	EntrySize = 120
	LabelSize = 32

	FamilyNetdev = 0
	FamilyIPv4   = 4
	FamilyIPv6   = 6
	FamilyInet   = 10

	Drop = 1
	Pass = 2

	Native  = 1
	Generic = 2
)

const (
	SourceIP uint32 = 1 << iota
	DestIP
	SourceMAC
	DestMAC
	SourcePort
	DestPort
	EtherType
	VLAN
	Protocol
	ICMPType
	Fragment
)

const (
	Unfragmented = iota
	FirstFragment
	LaterFragment
	AtomicFragment
)

// Entry mirrors struct tb_entry. Element zero carries snapshot metadata.
// A rule's Index is the key of the counter shared by its expanded alternatives.
type Entry struct {
	Packets, Bytes        uint64
	Flags, Index          uint32
	Source, Dest          [16]byte
	SourceHW, DestHW      [6]byte
	SourceLow, SourceHigh uint16
	DestLow, DestHigh     uint16
	Ether, VLAN           uint16
	Family, Protocol      uint8
	SourceBits, DestBits  uint8
	ICMP, Fragment        uint8
	Verdict, Mode         uint8
	Label                 [LabelSize]byte
}
