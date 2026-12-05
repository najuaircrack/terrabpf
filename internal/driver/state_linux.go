//go:build linux && (amd64 || arm64)

package driver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	bpffs      = "/sys/fs/bpf"
	bpfFSMagic = 0xcafe4a11
	stateRoot  = "terrabpf_v1"
	linkPin    = "tb_link"
	progPin    = "tb_ingress"
	mapPin     = "tb_active"
)

var errIncompatible = errors.New("incompatible Terrabpf kernel state")

type deviceState struct {
	target  Target
	ifindex int
	dir     string
	lock    *os.File
}

func openState(ctx context.Context, target Target, create bool) (deviceState, error) {
	s := deviceState{target: target}
	device, err := net.InterfaceByName(target.Device)
	if err != nil {
		return s, fmt.Errorf("look up interface %q: %w", target.Device, err)
	}
	s.ifindex = device.Index

	var fs syscall.Statfs_t
	if err := syscall.Statfs(bpffs, &fs); err != nil {
		return s, fmt.Errorf("inspect %s: %w", bpffs, err)
	}
	if uint32(fs.Type) != bpfFSMagic {
		return s, fmt.Errorf("%s must be mounted as bpffs in the current mount namespace", bpffs)
	}
	var ns syscall.Stat_t
	if err := syscall.Stat("/proc/self/ns/net", &ns); err != nil {
		return s, fmt.Errorf("identify current network namespace: %w", err)
	}
	root := filepath.Join(bpffs, stateRoot)
	namespace := filepath.Join(root, fmt.Sprintf("ns_%x_%x", ns.Dev, ns.Ino))
	for _, dir := range []string{root, namespace} {
		if err := privateDirectory(dir, create); err != nil {
			if !create && missing(err) {
				return s, nil
			}
			return s, err
		}
	}
	s.lock, err = os.Open(namespace)
	if err != nil {
		return s, err
	}
	if err := lockDirectory(ctx, s.lock); err != nil {
		s.close()
		return s, fmt.Errorf("lock namespace state: %w", err)
	}
	s.dir = filepath.Join(namespace, fmt.Sprintf("if_%d", s.ifindex))
	return s, nil
}

func lockDirectory(ctx context.Context, file *os.File) error {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func privateDirectory(path string, create bool) error {
	if create {
		if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) {
			return err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	id, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 || !ok || id.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("state directory %s must be private and owned by the current user", path)
	}
	return nil
}

func (s deviceState) close() {
	if s.lock != nil {
		_ = s.lock.Close()
	}
}

func (s deviceState) path(name string) string { return filepath.Join(s.dir, name) }

func (s deviceState) kernelLink() (fd, linkInfo, bool, error) {
	var info linkInfo
	if s.dir == "" {
		return 0, info, false, nil
	}
	if err := privateDirectory(s.dir, false); err != nil {
		if missing(err) {
			return 0, info, false, nil
		}
		return 0, info, false, err
	}
	f, err := getPinned(s.path(linkPin))
	if err != nil {
		if missing(err) {
			return 0, info, false, nil
		}
		return 0, info, false, fmt.Errorf("open attachment pin: %w", err)
	}
	if err = getInfo(f, &info); err == nil &&
		(info.Type != xdpLink || (info.IfIndex != 0 && info.IfIndex != uint32(s.ifindex))) {
		err = errIncompatible
	}
	if err != nil {
		f.close()
		return 0, info, false, fmt.Errorf("verify pinned XDP link: %w", err)
	}
	return f, info, true, nil
}

func (s deviceState) sameDevice() error {
	current, err := net.InterfaceByName(s.target.Device)
	if err != nil || current.Index != s.ifindex {
		return fmt.Errorf("interface %q changed during the operation", s.target.Device)
	}
	return nil
}

// removePins never removes arbitrary objects or recurses in bpffs.
func (s deviceState) removePins() error {
	var result error
	for _, name := range []string{linkPin, progPin, mapPin} {
		if err := os.Remove(s.path(name)); err != nil && !missing(err) {
			result = errors.Join(result, err)
		}
	}
	if err := os.Remove(s.dir); err != nil && !missing(err) {
		result = errors.Join(result, err)
	}
	return result
}

func (s deviceState) getProgram() (fd, programInfo, error) {
	var info programInfo
	f, err := getPinned(s.path(progPin))
	if err != nil {
		return 0, info, err
	}
	if err = getInfo(f, &info); err == nil && (info.Type != xdpProgram || info.MapCount != 1) {
		err = errIncompatible
	}
	if err != nil {
		f.close()
		return 0, programInfo{}, err
	}
	return f, info, nil
}

func (s deviceState) openActive(program fd) (fd, mapInfo, error) {
	var mapID uint32
	// A nil MapIDs buffer on the first info call returned the size. Request
	// exactly one ID so a damaged or foreign pin cannot overflow our buffer.
	info := programInfo{MapCount: 1, MapIDs: &mapID}
	if err := getInfo(program, &info); err != nil {
		return 0, mapInfo{}, err
	}
	if info.MapCount != 1 {
		return 0, mapInfo{}, errIncompatible
	}
	f, err := getPinned(s.path(mapPin))
	if err != nil {
		return 0, mapInfo{}, err
	}
	var m mapInfo
	if err = getInfo(f, &m); err == nil &&
		(m.ID != mapID || m.Type != arrayOfMaps || m.KeySize != 4 || m.ValueSize != 4 || m.MaxEntries != 1) {
		err = errIncompatible
	}
	if err != nil {
		f.close()
		return 0, mapInfo{}, err
	}
	return f, m, nil
}

func (s deviceState) managedMap(link linkInfo) (fd, mapInfo, error) {
	prog, info, err := s.getProgram()
	if err != nil {
		return 0, mapInfo{}, fmt.Errorf("verify pinned program: %w", err)
	}
	defer prog.close()
	if info.ID != link.ProgramID {
		return 0, mapInfo{}, fmt.Errorf("pinned program ID differs from link program ID: %w", errIncompatible)
	}
	f, m, err := s.openActive(prog)
	if err != nil {
		return 0, mapInfo{}, fmt.Errorf("verify pinned active map: %w", err)
	}
	return f, m, nil
}
