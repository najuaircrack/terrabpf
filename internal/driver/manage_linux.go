//go:build linux && (amd64 || arm64)

package driver

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/najuaircrack/terrabpf/internal/abi"
	"github.com/najuaircrack/terrabpf/internal/rules"
)

func validHeader(h abi.Entry) bool {
	validFamily := h.Family == abi.FamilyNetdev || h.Family == abi.FamilyInet ||
		h.Family == abi.FamilyIPv4 || h.Family == abi.FamilyIPv6
	return h.Flags == abi.Magic && h.Index <= abi.MaxRules &&
		validFamily && validVerdict(h.Verdict) && validVerdict(h.Protocol) &&
		(h.Mode == abi.Native || h.Mode == abi.Generic) && h.ICMP <= 1
}

func validVerdict(v uint8) bool { return v == abi.Drop || v == abi.Pass }

func modeID(mode string) (uint8, error) {
	switch mode {
	case "":
		return 0, nil
	case "native":
		return abi.Native, nil
	case "generic":
		return abi.Generic, nil
	default:
		return 0, fmt.Errorf("invalid XDP mode %q (use native or generic)", mode)
	}
}

func modeName(mode uint8) string {
	if mode == abi.Generic {
		return "generic"
	}
	return "native"
}

func generation(h abi.Entry) string {
	return hex.EncodeToString(h.Source[:]) + hex.EncodeToString(h.Dest[:])
}

func label(entry abi.Entry) string {
	prefix, _, _ := strings.Cut(string(entry.Label[:]), "\x00")
	return prefix
}

func (s deviceState) report(link linkInfo, m mapInfo, h abi.Entry) State {
	out := State{Device: s.target.Device, IfIndex: s.ifindex}
	if link.IfIndex == 0 {
		return out
	}
	out.Attached = true
	out.Mode = modeName(h.Mode)
	out.LinkID, out.ProgramID, out.MapID = link.ID, link.ProgramID, m.ID
	out.Pending = h.ICMP == 1
	if !out.Pending {
		out.Generation, out.Table, out.Family = generation(h), label(h), rules.FamilyName(h.Family)
		out.Entries, out.Policy, out.Malformed = h.Index, rules.VerdictName(h.Verdict), rules.VerdictName(h.Protocol)
	}
	return out
}

func prepare(policy Policy, mode uint8) (fd, abi.Entry, error) {
	header := policy.Header
	header.Mode = mode
	if !validHeader(header) || uint32(len(policy.Matches)) != header.Index {
		return 0, header, errIncompatible
	}
	snap, err := newSnapshot()
	if err != nil {
		return 0, header, fmt.Errorf("allocate rules snapshot: %w", err)
	}
	if err := populate(snap, header, policy.Matches); err != nil {
		snap.close()
		return 0, header, err
	}
	return snap, header, nil
}

func populate(snap fd, header abi.Entry, entries []abi.Entry) error {
	if err := update(snap, 0, header); err != nil {
		return fmt.Errorf("write snapshot header: %w", err)
	}
	for i, entry := range entries {
		if err := update(snap, uint32(i+1), entry); err != nil {
			return fmt.Errorf("write snapshot entry %d: %w", i+1, err)
		}
	}
	if _, err := fdCommand(mapFreeze, uint32(snap)); err != nil {
		return fmt.Errorf("freeze candidate snapshot: %w", err)
	}
	return nil
}

func publish(outer, snapshot fd) error {
	if err := update(outer, 0, uint32(snapshot)); err != nil {
		return fmt.Errorf("publish rules snapshot: %w", err)
	}
	return nil
}

func Apply(ctx context.Context, target Target, options ApplyOptions, policy Policy) (State, error) {
	expect := strings.ToLower(options.Expect)
	if expect != "" && expect != "none" {
		if _, err := hex.DecodeString(expect); len(expect) != 64 || err != nil {
			return State{}, errors.New("--expect requires a 64-digit generation or none")
		}
	}
	requested, err := modeID(options.Mode)
	if err != nil {
		return State{}, err
	}
	s, err := openState(ctx, target, true)
	if err != nil {
		return State{}, err
	}
	defer s.close()

	link, current, found, err := s.kernelLink()
	if err != nil {
		return State{}, err
	}
	if found {
		defer link.close()
		if current.IfIndex != 0 {
			return s.reload(ctx, link, current, requested, expect, policy)
		}
	}
	if requested == 0 {
		requested = abi.Native
	}
	if err := checkGeneration(expect, "none"); err != nil {
		return State{}, err
	}
	return s.firstAttach(ctx, options.Object, policy, requested)
}

func checkGeneration(expected, actual string) error {
	if expected != "" && expected != actual {
		return fmt.Errorf("generation conflict: expected %s, found %s", expected, actual)
	}
	return nil
}

func (s deviceState) reload(ctx context.Context, attachment fd, link linkInfo, mode uint8, expect string, policy Policy) (State, error) {
	active, m, err := s.managedMap(link)
	if err != nil {
		return State{}, err
	}
	defer active.close()
	prev, h, err := readSnapshot(active)
	if err != nil {
		return State{}, fmt.Errorf("read active rules snapshot: %w", err)
	}
	prev.close()
	actual := "none"
	if h.ICMP == 0 {
		actual = generation(h)
	}
	if err := checkGeneration(expect, actual); err != nil {
		return State{}, err
	}
	if mode != 0 && mode != h.Mode {
		return State{}, fmt.Errorf("interface already uses %s XDP; detach it before changing mode", modeName(h.Mode))
	}
	if h.ICMP == 0 && h.Source == policy.Header.Source && h.Dest == policy.Header.Dest {
		return s.reportLive(attachment, m, h)
	}
	snap, next, err := prepare(policy, h.Mode)
	if err != nil {
		return State{}, err
	}
	defer snap.close()
	if err := ctx.Err(); err != nil {
		return State{}, err
	}
	if err := s.sameDevice(); err != nil {
		return State{}, err
	}
	if err := publish(active, snap); err != nil {
		return State{}, err
	}
	return s.reportLive(attachment, m, next)
}

func (s deviceState) reportLive(link fd, m mapInfo, h abi.Entry) (State, error) {
	var current linkInfo
	if err := getInfo(link, &current); err != nil {
		return State{}, fmt.Errorf("snapshot is published but the attachment could not be verified: %w", err)
	}
	if current.IfIndex != uint32(s.ifindex) {
		return State{}, errors.New("the interface lost its XDP attachment during load")
	}
	return s.report(current, m, h), nil
}

func (s deviceState) firstAttach(ctx context.Context, object string, policy Policy, mode uint8) (_ State, result error) {
	abs, err := filepath.Abs(object)
	if err != nil {
		return State{}, err
	}
	snap, h, err := prepare(policy, mode)
	if err != nil {
		return State{}, err
	}
	defer snap.close()

	if err := s.removePins(); err != nil {
		return State{}, fmt.Errorf("recover incomplete interface state: %w", err)
	}
	if err := privateDirectory(s.dir, true); err != nil {
		return State{}, err
	}
	committed := false
	defer func() {
		if result != nil && !committed {
			if err := s.removePins(); err != nil {
				result = errors.Join(result, fmt.Errorf("clean incomplete interface state: %w", err))
			}
		}
	}()

	command := exec.CommandContext(ctx, "bpftool", "prog", "load", abs, s.path(progPin),
		"type", "xdp", "pinmaps", s.dir)
	// Keep the flock alive while bpftool can still create pins, including
	// if the CLI dies before Wait. The child inherits the same description.
	command.ExtraFiles = []*os.File{s.lock}
	output, err := command.CombinedOutput()
	if err != nil {
		return State{}, fmt.Errorf("load XDP object with bpftool: %w\n%s", err, strings.TrimSpace(string(output)))
	}
	prog, details, err := s.getProgram()
	if err != nil {
		return State{}, fmt.Errorf("inspect newly loaded XDP program: %w", err)
	}
	defer prog.close()
	active, m, err := s.openActive(prog)
	if err != nil {
		return State{}, fmt.Errorf("open newly loaded active map: %w", err)
	}
	defer active.close()
	bootstrap, _, err := prepare(Policy{Header: abi.Entry{
		Flags: abi.Magic, Verdict: abi.Pass, Protocol: abi.Pass, ICMP: 1,
	}}, mode)
	if err != nil {
		return State{}, err
	}
	defer bootstrap.close()
	if err := publish(active, bootstrap); err != nil {
		return State{}, err
	}
	if err := ctx.Err(); err != nil {
		return State{}, err
	}
	if err := s.sameDevice(); err != nil {
		return State{}, err
	}
	link, err := attachXDP(prog, s.ifindex, mode)
	if err != nil {
		return State{}, fmt.Errorf("attach %s XDP to %s (an existing attachment is never replaced): %w", modeName(mode), s.target.Device, err)
	}
	defer link.close()

	var linkInfo linkInfo
	if err := getInfo(link, &linkInfo); err != nil {
		return State{}, fmt.Errorf("read new link identity: %w", err)
	}
	if linkInfo.IfIndex != uint32(s.ifindex) || linkInfo.ProgramID != details.ID {
		return State{}, fmt.Errorf("new XDP link no longer owns the intended interface: %w", errIncompatible)
	}
	if err := pin(link, s.path(linkPin)); err != nil {
		return State{}, fmt.Errorf("pin XDP link: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return State{}, err
	}
	if err := s.sameDevice(); err != nil {
		return State{}, err
	}
	if err := publish(active, snap); err != nil {
		return State{}, err
	}
	committed = true
	return s.reportLive(link, m, h)
}

func Inspect(ctx context.Context, target Target, counters bool) (State, error) {
	s, err := openState(ctx, target, false)
	if err != nil {
		return State{}, err
	}
	defer s.close()
	f, link, found, err := s.kernelLink()
	if err != nil {
		return State{}, err
	}
	if found {
		defer f.close()
	}
	if link.IfIndex == 0 {
		return s.report(link, mapInfo{}, abi.Entry{}), nil
	}
	active, m, err := s.managedMap(link)
	if err != nil {
		return State{}, err
	}
	defer active.close()
	snap, h, err := readSnapshot(active)
	if err != nil {
		return State{}, fmt.Errorf("read active rules snapshot: %w", err)
	}
	defer snap.close()
	out := s.report(link, m, h)
	if counters && !out.Pending {
		out.Counters, err = readCounters(snap, h)
		if err != nil {
			return State{}, fmt.Errorf("read counters: %w", err)
		}
	}
	return out, nil
}

func readCounters(snap fd, h abi.Entry) ([]Counter, error) {
	out := make([]Counter, 0, h.Index+3)
	for i := uint32(1); i <= h.Index; i++ {
		entry, err := lookup[abi.Entry](snap, i)
		if err != nil {
			return nil, err
		}
		if entry.Index < 1 || entry.Index > i || !validVerdict(entry.Verdict) {
			return nil, errIncompatible
		}
		if entry.Index == i {
			out = append(out, entryCounter(entry, "rule", label(entry), entry.Verdict))
		}
	}
	for _, special := range []struct {
		key     uint32
		kind    string
		verdict uint8
	}{
		{abi.PolicyKey, "policy", h.Verdict},
		{abi.BadKey, "malformed", h.Protocol},
		{abi.BypassKey, "out_of_family", abi.Pass},
	} {
		entry, err := lookup[abi.Entry](snap, special.key)
		if err != nil {
			return nil, err
		}
		out = append(out, entryCounter(entry, special.kind, "", special.verdict))
	}
	return out, nil
}

func entryCounter(entry abi.Entry, kind, name string, verdict uint8) Counter {
	return Counter{kind, name, rules.VerdictName(verdict), entry.Packets, entry.Bytes}
}

func Detach(ctx context.Context, target Target) error {
	s, err := openState(ctx, target, false)
	if err != nil {
		return err
	}
	defer s.close()
	if s.dir == "" {
		return nil
	}
	f, link, found, err := s.kernelLink()
	if err != nil {
		return err
	}
	if found {
		defer f.close()
	}
	if link.IfIndex != 0 {
		active, _, err := s.managedMap(link)
		if err != nil {
			return err
		}
		active.close()
		// Only the verified pinned link is a detach target, even if another
		// actor changes the interface's attachments during this call.
		if _, err := fdCommand(linkDetach, uint32(f)); err != nil {
			return fmt.Errorf("detach owned XDP link: %w", err)
		}
	}
	if err := s.removePins(); err != nil {
		return fmt.Errorf("clean Terrabpf pins after detach: %w", err)
	}
	return nil
}
