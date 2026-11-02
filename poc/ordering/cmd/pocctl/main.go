// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Command pocctl edits and prints the mock API's data file directly. It plays
// the part of someone using the product UI, so scenarios can change a policy
// behind Terraform's back, and it prints the live order of any policy.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"example.com/terraform-provider-orderpoc/internal/mockapi"
)

const usage = `usage: pocctl [-data FILE] <command> [args]

Global flags:
  -data FILE   mock API data file (default $ORDERPOC_DATA_FILE, then orderpoc.data.json)

Commands:
  policies                              list policy names
  list <policy> [-json]                 print the policy as the API stores it
  create-rule <policy> -description D -action allow|block [-disabled] [-section ID]
                                        add a rule at the end of the policy, or of a section
  create-section <policy> -description D
                                        add an empty section at the end of the policy
  reorder-policy <policy> ENTRY...      set the order of the whole policy. ENTRY is
                                        section:ID, rule:ID (top level) or rule:ID@SECTION_ID.
                                        Every item must be listed, and a rule's section must
                                        be the one directly above it
  reorder-section <policy> <section id> RULE_ID...
                                        set the rules of a section; a rule from elsewhere moves in
  delete <policy> <id>                  delete a rule or an empty section
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "pocctl:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	global := flag.NewFlagSet("pocctl", flag.ContinueOnError)
	global.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	dataFile := global.String("data", "", "")
	if err := global.Parse(args); err != nil {
		return err
	}
	rest := global.Args()
	if len(rest) == 0 {
		global.Usage()
		return fmt.Errorf("missing command")
	}

	client, err := newClient(*dataFile)
	if err != nil {
		return err
	}

	cmd, cmdArgs := rest[0], rest[1:]
	switch cmd {
	case "policies":
		names, err := client.ListPolicies()
		if err != nil {
			return err
		}
		for _, n := range names {
			fmt.Fprintln(out, n)
		}
		return nil
	case "list":
		return cmdList(client, cmdArgs, out)
	case "create-rule":
		return cmdCreateRule(client, cmdArgs, out)
	case "create-section":
		return cmdCreateSection(client, cmdArgs, out)
	case "reorder-policy":
		return cmdReorderPolicy(client, cmdArgs)
	case "reorder-section":
		return cmdReorderSection(client, cmdArgs)
	case "delete":
		return cmdDelete(client, cmdArgs)
	default:
		global.Usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func newClient(dataFile string) (*mockapi.Client, error) {
	if dataFile == "" {
		dataFile = os.Getenv("ORDERPOC_DATA_FILE")
	}
	if dataFile == "" {
		dataFile = "orderpoc.data.json"
	}
	return mockapi.New(mockapi.Options{DataFile: dataFile})
}

// positional splits off n leading positional arguments, leaving the flags.
func positional(args []string, n int, form string) ([]string, []string, error) {
	if len(args) < n {
		return nil, nil, fmt.Errorf("usage: pocctl %s", form)
	}
	for _, a := range args[:n] {
		if strings.HasPrefix(a, "-") {
			return nil, nil, fmt.Errorf("usage: pocctl %s", form)
		}
	}
	return args[:n], args[n:], nil
}

func cmdList(c *mockapi.Client, args []string, out io.Writer) error {
	pos, flags, err := positional(args, 1, "list <policy> [-json]")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	p, err := c.Snapshot(pos[0])
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(p)
	}
	PrintTree(out, p)
	return nil
}

// PrintTree renders a policy in evaluation order, one row per item with its
// stored position (0, 1, 2... over the whole policy) and its description.
func PrintTree(out io.Writer, p mockapi.Policy) {
	fmt.Fprintf(out, "policy %q\n", p.Name)
	if len(p.Items) == 0 {
		fmt.Fprintln(out, "  (empty)")
		return
	}
	tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	for _, it := range p.Items {
		if it.Type == mockapi.TypeSection {
			fmt.Fprintf(tw, "  %d\tsection\t%s\t\t%s\n", it.Position, it.Description, it.ID)
			continue
		}
		indent := ""
		if it.SectionID != "" {
			indent = "  "
		}
		state := it.Action
		if !it.IsEnabled() {
			state += " (disabled)"
		}
		fmt.Fprintf(tw, "  %d\t%srule\t%s\t%s\t%s\n", it.Position, indent, it.Description, state, it.ID)
	}
	_ = tw.Flush()
}

func cmdCreateRule(c *mockapi.Client, args []string, out io.Writer) error {
	pos, flags, err := positional(args, 1, "create-rule <policy> -description D -action allow|block ...")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("create-rule", flag.ContinueOnError)
	desc := fs.String("description", "", "")
	action := fs.String("action", "", "")
	disabled := fs.Bool("disabled", false, "")
	section := fs.String("section", "", "")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	r, err := c.CreateRule(pos[0], mockapi.RuleInput{Description: *desc, Enabled: !*disabled, Action: *action}, *section)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, r.ID)
	return nil
}

func cmdCreateSection(c *mockapi.Client, args []string, out io.Writer) error {
	pos, flags, err := positional(args, 1, "create-section <policy> -description D")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("create-section", flag.ContinueOnError)
	desc := fs.String("description", "", "")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	s, err := c.CreateSection(pos[0], mockapi.SectionInput{Description: *desc})
	if err != nil {
		return err
	}
	fmt.Fprintln(out, s.ID)
	return nil
}

// parseEntry reads section:ID, rule:ID or rule:ID@SECTION_ID.
func parseEntry(arg string) (mockapi.PositionEntry, error) {
	kind, rest, ok := strings.Cut(arg, ":")
	if !ok || rest == "" {
		return mockapi.PositionEntry{}, fmt.Errorf("entry %q: want section:ID, rule:ID or rule:ID@SECTION_ID", arg)
	}
	id, section, _ := strings.Cut(rest, "@")
	switch kind {
	case "section":
		if section != "" {
			return mockapi.PositionEntry{}, fmt.Errorf("entry %q: a section is not in a section", arg)
		}
		return mockapi.PositionEntry{Type: mockapi.TypeSection, ID: id}, nil
	case "rule":
		return mockapi.PositionEntry{Type: mockapi.TypeRule, ID: id, SectionID: section}, nil
	}
	return mockapi.PositionEntry{}, fmt.Errorf("entry %q: want section:ID, rule:ID or rule:ID@SECTION_ID", arg)
}

func cmdReorderPolicy(c *mockapi.Client, args []string) error {
	pos, rest, err := positional(args, 1, "reorder-policy <policy> ENTRY...")
	if err != nil {
		return err
	}
	var entries []mockapi.PositionEntry
	for _, a := range rest {
		e, err := parseEntry(a)
		if err != nil {
			return err
		}
		entries = append(entries, e)
	}
	return c.ReorderPolicy(pos[0], entries)
}

func cmdReorderSection(c *mockapi.Client, args []string) error {
	pos, rest, err := positional(args, 2, "reorder-section <policy> <section id> RULE_ID...")
	if err != nil {
		return err
	}
	return c.ReorderSection(pos[0], pos[1], rest)
}

func cmdDelete(c *mockapi.Client, args []string) error {
	pos, _, err := positional(args, 2, "delete <policy> <id>")
	if err != nil {
		return err
	}
	if strings.HasPrefix(pos[1], "0SR") {
		return c.DeleteSection(pos[0], pos[1])
	}
	return c.DeleteRule(pos[0], pos[1])
}
