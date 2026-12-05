package driver

import (
	"errors"

	"github.com/najuaircrack/terrabpf/internal/abi"
)

var ErrUnsupported = errors.New("kernel operations require Linux amd64 or arm64")

const DefaultObject = "/usr/local/lib/terrabpf/terrabpf.bpf.o"

type Target struct {
	Device string
}

type ApplyOptions struct {
	Mode   string
	Object string
	Expect string
}

type Policy struct {
	Header  abi.Entry
	Matches []abi.Entry
}

type State struct {
	Device     string    `json:"device"`
	IfIndex    int       `json:"ifindex"`
	Attached   bool      `json:"attached"`
	Mode       string    `json:"mode,omitempty"`
	LinkID     uint32    `json:"link_id,omitempty"`
	ProgramID  uint32    `json:"program_id,omitempty"`
	MapID      uint32    `json:"map_id,omitempty"`
	Pending    bool      `json:"pending,omitempty"`
	Generation string    `json:"generation,omitempty"`
	Table      string    `json:"table,omitempty"`
	Family     string    `json:"family,omitempty"`
	Entries    uint32    `json:"entries,omitempty"`
	Policy     string    `json:"policy,omitempty"`
	Malformed  string    `json:"malformed,omitempty"`
	Counters   []Counter `json:"counters,omitempty"`
}

type Counter struct {
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Verdict string `json:"verdict"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}
