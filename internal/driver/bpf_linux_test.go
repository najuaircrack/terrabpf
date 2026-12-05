//go:build linux && (amd64 || arm64)

package driver

import (
	"testing"
	"unsafe"

	"github.com/najuaircrack/terrabpf/internal/abi"
)

func TestLinuxUAPILayout(t *testing.T) {
	var element elementAttr
	var info programInfo
	var link linkInfo
	var attr mapCreateAttr
	var entry abi.Entry
	want := []struct {
		field         string
		got, expected uintptr
	}{
		{"bpf_attr.map_name", unsafe.Offsetof(attr.Name), 28},
		{"bpf_attr.key", unsafe.Offsetof(element.Key), 8},
		{"bpf_attr.value", unsafe.Offsetof(element.Value), 16},
		{"bpf_attr.flags", unsafe.Offsetof(element.Flags), 24},
		{"bpf_prog_info.nr_map_ids", unsafe.Offsetof(info.MapCount), 52},
		{"bpf_prog_info.map_ids", unsafe.Offsetof(info.MapIDs), 56},
		{"bpf_link_info.xdp.ifindex", unsafe.Offsetof(link.IfIndex), 16},
		{"entry flags", unsafe.Offsetof(entry.Flags), 16},
		{"entry transport operands", unsafe.Offsetof(entry.SourceLow), 68},
		{"entry name", unsafe.Offsetof(entry.Label), 88},
		{"entry size", unsafe.Sizeof(entry), abi.EntrySize},
	}
	for _, check := range want {
		if check.got != check.expected {
			t.Errorf("%s is %d, want %d", check.field, check.got, check.expected)
		}
	}
}
