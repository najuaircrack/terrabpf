package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/najuaircrack/terrabpf/internal/abi"
	"github.com/najuaircrack/terrabpf/internal/driver"
	"github.com/najuaircrack/terrabpf/internal/rules"
)

const usage = `Terrabpf applies ingress policy on Linux XDP.

  terrabpf check <file|->
  terrabpf plan [--json] <file|->
  terrabpf load --dev <name> [--mode native|generic] [--object <file>] [--expect <generation|none>] [--json] <file|->
  terrabpf status --dev <name> [--json]
  terrabpf stats --dev <name> [--json]
  terrabpf detach --dev <name>
`

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "terrabpf:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, input io.Reader, output io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := io.WriteString(output, usage)
		return err
	}
	command := args[0]
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var target driver.Target
	var options driver.ApplyOptions
	var useJSON bool
	switch command {
	case "load", "status", "stats", "detach":
		fs.StringVar(&target.Device, "dev", "", "network interface")
	case "check", "plan":
	default:
		return fmt.Errorf("unknown command %q (see terrabpf help)", command)
	}
	if command == "load" {
		fs.StringVar(&options.Expect, "expect", "", "required active generation or none")
		fs.StringVar(&options.Mode, "mode", "", "native or generic")
		fs.StringVar(&options.Object, "object", driver.DefaultObject, "trusted XDP object for first attach")
	}
	if command == "plan" || command == "load" || command == "status" || command == "stats" {
		fs.BoolVar(&useJSON, "json", false, "write JSON")
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, err = io.WriteString(output, usage)
		}
		return err
	}

	switch command {
	case "check", "plan", "load":
		if fs.NArg() != 1 {
			return fmt.Errorf("%s requires one rules file or - for stdin", command)
		}
		if command == "load" && target.Device == "" {
			return errors.New("load requires --dev")
		}
		p, err := readPolicy(fs.Arg(0), input)
		if err != nil {
			return err
		}
		switch command {
		case "check":
			_, err := fmt.Fprintf(output, "valid %s (%d/%d entries)\n", p.Generation, p.Entries, abi.MaxRules)
			return err
		case "plan":
			if useJSON {
				return writeJSON(output, p)
			}
			return printPlan(output, p)
		default:
			state, err := driver.Apply(ctx, target, options, driver.Policy{Header: p.Header, Matches: p.Matches})
			if err != nil {
				return err
			}
			return printState(output, state, useJSON)
		}
	default:
		if fs.NArg() != 0 || target.Device == "" {
			return fmt.Errorf("%s requires --dev <name>", command)
		}
		if command == "detach" {
			if err := driver.Detach(ctx, target); err != nil {
				return err
			}
			_, err := fmt.Fprintf(output, "%s has no Terrabpf attachment\n", target.Device)
			return err
		}
		state, err := driver.Inspect(ctx, target, command == "stats")
		if err != nil {
			return err
		}
		return printState(output, state, useJSON)
	}
}

func readPolicy(path string, input io.Reader) (rules.Compiled, error) {
	if path != "-" {
		info, err := os.Stat(path)
		if err != nil {
			return rules.Compiled{}, err
		}
		if !info.Mode().IsRegular() {
			return rules.Compiled{}, fmt.Errorf("%s is not a regular file (use - to read stdin)", path)
		}
		f, err := os.Open(path)
		if err != nil {
			return rules.Compiled{}, err
		}
		defer f.Close()
		input = f
	}
	source, err := io.ReadAll(io.LimitReader(input, rules.MaxSource+1))
	if err != nil {
		return rules.Compiled{}, fmt.Errorf("read %s: %w", path, err)
	}
	p, err := rules.Compile(string(source))
	if err != nil {
		return rules.Compiled{}, fmt.Errorf("%s:%w", path, err)
	}
	return p, nil
}

func writeJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func printPlan(w io.Writer, p rules.Compiled) error {
	_, err := fmt.Fprintf(w, "table %s %s, chain %s\npolicy %s, malformed %s\ngeneration %s\n%d/%d entries\n",
		p.Family, p.Table, p.Chain, p.Policy, p.Malformed, p.Generation, p.Entries, abi.MaxRules)
	if err != nil {
		return err
	}
	for _, rule := range p.Rules {
		if _, err := fmt.Fprintf(w, "  %s %s (%d entries, line %d)\n", rule.Name, rule.Verdict, rule.Entries, rule.Line); err != nil {
			return err
		}
	}
	return nil
}

func printState(w io.Writer, state driver.State, useJSON bool) error {
	if useJSON {
		return writeJSON(w, state)
	}
	if !state.Attached {
		_, err := fmt.Fprintf(w, "%s has no Terrabpf attachment\n", state.Device)
		return err
	}
	if state.Pending {
		_, err := fmt.Fprintf(w, "%s %s XDP, link %d, pending policy; passing all frames\n", state.Device, state.Mode, state.LinkID)
		return err
	}
	if _, err := fmt.Fprintf(w, "%s %s XDP, link %d, program %d\ntable %s %s, policy %s, malformed %s\ngeneration %s\n",
		state.Device, state.Mode, state.LinkID, state.ProgramID, state.Family, state.Table, state.Policy, state.Malformed, state.Generation); err != nil {
		return err
	}
	for _, c := range state.Counters {
		name := c.Name
		if name == "" {
			name = c.Kind
		}
		if _, err := fmt.Fprintf(w, "  %-31s %-6s %d packets %d bytes\n", name, c.Verdict, c.Packets, c.Bytes); err != nil {
			return err
		}
	}
	return nil
}
