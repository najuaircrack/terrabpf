//go:build linux && (amd64 || arm64)

package driver

import (
	"os"
	"syscall"
	"unsafe"

	"github.com/najuaircrack/terrabpf/internal/abi"
)

// Linux UAPI from include/uapi/linux/bpf.h. All pointer fields in these
// syscall attributes occupy an aligned 64-bit slot.
const (
	mapCreate     = 0
	mapLookupElem = 1
	mapUpdateElem = 2
	objPin        = 6
	objGet        = 7
	mapFDByID     = 14
	objGetInfo    = 15
	mapFreeze     = 22
	linkCreate    = 28
	linkDetach    = 34

	arrayMap       = 2
	arrayOfMaps    = 12
	xdpProgram     = 6
	xdpAttach      = 37
	xdpLink        = 6
	xdpGenericFlag = 1 << 1
	xdpNativeFlag  = 1 << 2
)

type fd uint32

func (f fd) close() { _ = syscall.Close(int(f)) }

func bpf[T any](command uintptr, attr *T) (uint32, error) {
	r, _, err := syscall.Syscall(bpfSyscall, command, uintptr(unsafe.Pointer(attr)), unsafe.Sizeof(*attr))
	if err != 0 {
		return 0, err
	}
	return uint32(r), nil
}

type mapCreateAttr struct {
	Type, KeySize, ValueSize, MaxEntries uint32
	Flags, InnerFD, NUMANode             uint32
	Name                                 [16]byte
}

func newSnapshot() (fd, error) {
	attr := mapCreateAttr{Type: arrayMap, KeySize: 4, ValueSize: abi.EntrySize, MaxEntries: abi.Entries}
	copy(attr.Name[:], "tb_snapshot")
	v, err := bpf(mapCreate, &attr)
	return fd(v), err
}

type objectPath struct {
	Path      *byte
	FD, Flags uint32
}

func getPinned(path string) (fd, error) {
	name, err := syscall.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	v, err := bpf(objGet, &objectPath{Path: name})
	return fd(v), err
}

func pin(f fd, path string) error {
	name, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	_, err = bpf(objPin, &objectPath{Path: name, FD: uint32(f)})
	return err
}

type elementAttr struct {
	FD    fd
	_     uint32
	Key   *uint32
	Value unsafe.Pointer
	Flags uint64
}

func lookup[T any](f fd, key uint32) (T, error) {
	var value T
	_, err := bpf(mapLookupElem, &elementAttr{FD: f, Key: &key, Value: unsafe.Pointer(&value)})
	return value, err
}

func update[T any](f fd, key uint32, value T) error {
	_, err := bpf(mapUpdateElem, &elementAttr{FD: f, Key: &key, Value: unsafe.Pointer(&value)})
	return err
}

func fdCommand(command uintptr, value uint32) (uint32, error) {
	return bpf(command, &value)
}

type infoAttr struct {
	FD   fd
	Size uint32
	Data unsafe.Pointer
}

func getInfo[T any](f fd, result *T) error {
	_, err := bpf(objGetInfo, &infoAttr{FD: f, Size: uint32(unsafe.Sizeof(*result)), Data: unsafe.Pointer(result)})
	return err
}

type mapInfo struct {
	Type, ID, KeySize, ValueSize, MaxEntries, Flags uint32
	Name                                            [16]byte
}

type programInfo struct {
	Type, ID                  uint32
	Tag                       [8]byte
	JITLen, TranslatedLen     uint32
	JIT, Translated, LoadTime uint64
	UID, MapCount             uint32
	MapIDs                    *uint32
	Name                      [16]byte
}

type linkInfo struct {
	Type, ID, ProgramID, _ uint32
	IfIndex, _             uint32
}

type xdpAttachAttr struct {
	ProgramFD                  fd
	IfIndex, AttachType, Flags uint32
}

func attachXDP(prog fd, ifindex int, mode uint8) (fd, error) {
	flags := uint32(xdpNativeFlag)
	if mode == abi.Generic {
		flags = xdpGenericFlag
	}
	v, err := bpf(linkCreate, &xdpAttachAttr{prog, uint32(ifindex), xdpAttach, flags})
	return fd(v), err
}

func readSnapshot(outer fd) (fd, abi.Entry, error) {
	id, err := lookup[uint32](outer, 0)
	if err != nil {
		return 0, abi.Entry{}, err
	}
	raw, err := fdCommand(mapFDByID, id)
	if err != nil {
		return 0, abi.Entry{}, err
	}
	snapshot := fd(raw)
	var info mapInfo
	if err = getInfo(snapshot, &info); err == nil &&
		(info.Type != arrayMap || info.KeySize != 4 || info.ValueSize != abi.EntrySize || info.MaxEntries != abi.Entries) {
		err = errIncompatible
	}
	if err != nil {
		snapshot.close()
		return 0, abi.Entry{}, err
	}
	header, err := lookup[abi.Entry](snapshot, 0)
	if err != nil || !validHeader(header) {
		snapshot.close()
		if err == nil {
			err = errIncompatible
		}
		return 0, abi.Entry{}, err
	}
	return snapshot, header, nil
}

func missing(err error) bool {
	return os.IsNotExist(err)
}
