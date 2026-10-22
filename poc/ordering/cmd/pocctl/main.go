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

const usage = `usage: pocctl [-data FILE] [-ext LIST] <command> [args]

Global flags:
  -data FILE   mock API data file (default $ORDERPOC_DATA_FILE, then orderpoc.data.json)
  -ext LIST    comma-separated extensions the "server" supports (default: none,
               i.e. today's API; -ext all enables every extension)

Commands:
  policies                              list policy names
  list <policy> [-json]                 print the live order as a tree
  create-rule <policy> -name N -action allow|block [-description D] [-disabled]
              [-section ID] [-where top|bottom|before|after] [-anchor ID] [-position N]
  create-section <policy> -name N [-description D]
              [-where top|bottom|before|after] [-anchor ID] [-position N]
  move <policy> <id> -where top|bottom|before|after [-anchor ID] [-section ID]
  place <policy> <id> -position N [-section ID]   (position-ordered policies)
  delete <policy> <id>                  delete a rule or section
  convert <policy>                      switch a policy to position ordering

-position switches create-* to the positions extension; without it, the
placement flags are today's API create-time directive.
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
	extList := global.String("ext", "", "")
	if err := global.Parse(args); err != nil {
		return err
	}
	rest := global.Args()
	if len(rest) == 0 {
		global.Usage()
		return fmt.Errorf("missing command")
	}

	client, err := newClient(*dataFile, *extList)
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
	case "move":
		return cmdMove(client, cmdArgs)
	case "place":
		return cmdPlace(client, cmdArgs)
	case "delete":
		return cmdDelete(client, cmdArgs)
	case "convert":
		policy, _, err := positional(cmdArgs, 1, "convert <policy>")
		if err != nil {
			return err
		}
		return client.ConvertToPositionOrdering(policy[0])
	default:
		global.Usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func newClient(dataFile, extList string) (*mockapi.Client, error) {
	if dataFile == "" {
		dataFile = os.Getenv("ORDERPOC_DATA_FILE")
	}
	if dataFile == "" {
		dataFile = "orderpoc.data.json"
	}
	var ext []mockapi.Extension
	switch extList {
	case "all":
		ext = mockapi.KnownExtensions()
	case "":
	default:
		for _, e := range strings.Split(extList, ",") {
			ext = append(ext, mockapi.Extension(strings.TrimSpace(e)))
		}
	}
	return mockapi.New(mockapi.Options{DataFile: dataFile, Extensions: ext})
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
	p, err := c.GetPolicy(pos[0])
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

// PrintTree renders a policy in evaluation order. Index is the flat 1..N
// position the real API reports; the bracketed number is the stored sparse
// position of a position-ordered policy.
func PrintTree(out io.Writer, p mockapi.Policy) {
	fmt.Fprintf(out, "policy %q (%s ordering)\n", p.Name, p.Ordering)
	if len(p.Items) == 0 {
		fmt.Fprintln(out, "  (empty)")
		return
	}
	tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	idx := 0
	pos := func(v *int64) string {
		if v == nil {
			return ""
		}
		return fmt.Sprintf("[%d]", *v)
	}
	rule := func(indent string, r mockapi.Rule) {
		idx++
		state := r.Action
		if !r.Enabled {
			state += " (disabled)"
		}
		fmt.Fprintf(tw, "  %d\t%srule\t%s\t%s\t%s\t%s\n", idx, indent, pos(r.Position), r.Name, state, r.ID)
	}
	for _, it := range p.Items {
		if it.Section == nil {
			rule("", *it.Rule)
			continue
		}
		idx++
		fmt.Fprintf(tw, "  %d\tsection\t%s\t%s\t\t%s\n", idx, pos(it.Section.Position), it.Section.Name, it.Section.ID)
		for _, r := range it.Section.Rules {
			rule("  ", r)
		}
	}
	_ = tw.Flush()
}

type placementFlags struct {
	where, anchor, section *string
	position               *int64
}

func addPlacement(fs *flag.FlagSet, withSection bool) placementFlags {
	pf := placementFlags{
		where:    fs.String("where", "", ""),
		anchor:   fs.String("anchor", "", ""),
		position: fs.Int64("position", 0, ""),
	}
	if withSection {
		pf.section = fs.String("section", "", "")
	} else {
		empty := ""
		pf.section = &empty
	}
	return pf
}

func (pf placementFlags) manual() *mockapi.Placement {
	if *pf.where == "" && *pf.anchor == "" && *pf.section == "" {
		return nil
	}
	return &mockapi.Placement{Where: mockapi.Where(*pf.where), Anchor: *pf.anchor, SectionID: *pf.section}
}

func cmdCreateRule(c *mockapi.Client, args []string, out io.Writer) error {
	pos, flags, err := positional(args, 1, "create-rule <policy> -name N -action allow|block ...")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("create-rule", flag.ContinueOnError)
	name := fs.String("name", "", "")
	action := fs.String("action", "", "")
	desc := fs.String("description", "", "")
	disabled := fs.Bool("disabled", false, "")
	pf := addPlacement(fs, true)
	if err := fs.Parse(flags); err != nil {
		return err
	}
	in := mockapi.RuleInput{Name: *name, Description: *desc, Enabled: !*disabled, Action: *action}

	var r mockapi.Rule
	if *pf.position != 0 {
		p := *pf.position
		r, err = c.CreateRuleAt(pos[0], in, *pf.section, &p)
	} else {
		r, err = c.CreateRule(pos[0], in, pf.manual())
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(out, r.ID)
	return nil
}

func cmdCreateSection(c *mockapi.Client, args []string, out io.Writer) error {
	pos, flags, err := positional(args, 1, "create-section <policy> -name N ...")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("create-section", flag.ContinueOnError)
	name := fs.String("name", "", "")
	desc := fs.String("description", "", "")
	pf := addPlacement(fs, false)
	if err := fs.Parse(flags); err != nil {
		return err
	}
	in := mockapi.SectionInput{Name: *name, Description: *desc}

	var s mockapi.Section
	if *pf.position != 0 {
		p := *pf.position
		s, err = c.CreateSectionAt(pos[0], in, &p)
	} else {
		s, err = c.CreateSection(pos[0], in, pf.manual())
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(out, s.ID)
	return nil
}

func cmdMove(c *mockapi.Client, args []string) error {
	pos, flags, err := positional(args, 2, "move <policy> <id> -where top|bottom|before|after [-anchor ID] [-section ID]")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("move", flag.ContinueOnError)
	pf := addPlacement(fs, true)
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if *pf.where == "" {
		return fmt.Errorf("move needs -where")
	}
	return c.Move(pos[0], []mockapi.Move{{Subject: pos[1], Target: *pf.manual()}})
}

func cmdPlace(c *mockapi.Client, args []string) error {
	pos, flags, err := positional(args, 2, "place <policy> <id> -position N [-section ID]")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("place", flag.ContinueOnError)
	position := fs.Int64("position", 0, "")
	section := fs.String("section", "", "")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if *position == 0 {
		return fmt.Errorf("place needs -position")
	}
	if strings.HasPrefix(pos[1], "0SR") {
		if *section != "" {
			return fmt.Errorf("a section cannot be placed inside a section")
		}
		_, err = c.PlaceSection(pos[0], pos[1], *position)
		return err
	}
	_, err = c.PlaceRule(pos[0], pos[1], *section, *position)
	return err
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
