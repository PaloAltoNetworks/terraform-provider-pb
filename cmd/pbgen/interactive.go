// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/charmbracelet/huh"
	"golang.org/x/term"
)

// The interactive command exists because the flag form asks for things the
// repository already knows. generator_config.yml records every endpoint, and the
// filesystem records what has a generated schema and what is already
// implemented; cross-referencing the three turns "what do I type" into "pick one
// from the list". The list is the migration to-do, and it shrinks as you work.
func runNew(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("new takes no arguments; it asks. Use `pbgen resource` or "+
			"`pbgen list-datasource` for the scriptable form (got %v)", args)
	}
	if !interactive() {
		return errors.New("new needs a terminal.\n\n" +
			"In a script or CI, use the flag form instead:\n" +
			"    pbgen resource <name> --path <endpoint>\n" +
			"    pbgen list-datasource <name> --base <endpoint>")
	}

	cfg, err := loadGeneratorConfig(".")
	if err != nil {
		return err
	}
	s := takeSurvey(".", cfg)

	for _, m := range s.Missing {
		fmt.Fprintf(os.Stderr,
			"warning: %s is in generator_config.yml but internal/generated/%s does not exist.\n"+
				"         Run `make generate-schemas`. If it still does not appear, a transform\n"+
				"         dropped it — codegen reports that only as a WARN line.\n", m, m)
	}

	for _, n := range s.Standalone {
		fmt.Fprintf(os.Stderr, "note: %s is a singular data source with no resource; "+
			"pbgen has no template for it and it is not offered below\n", n)
	}

	kind, err := chooseKind(s)
	if err != nil {
		return err
	}

	switch kind {
	case "resource":
		return newResourceInteractive(s)
	case "list":
		return newListInteractive(s)
	default:
		return nil
	}
}

func chooseKind(s survey) (string, error) {
	opts := []huh.Option[string]{}
	if len(s.Resources) > 0 {
		opts = append(opts, huh.NewOption(
			fmt.Sprintf("resource  (%d waiting)", len(s.Resources)), "resource"))
	}
	if len(s.Lists) > 0 {
		opts = append(opts, huh.NewOption(
			fmt.Sprintf("plural data source  (%d waiting)", len(s.Lists)), "list"))
	}

	switch len(opts) {
	case 0:
		fmt.Printf("Nothing left to scaffold: all %d entries in generator_config.yml "+
			"already have a package.\n", len(s.Done))
		return "", nil
	case 1:
		return opts[0].Value, nil
	}

	var kind string
	err := huh.NewSelect[string]().
		Title("What are you adding?").
		Options(opts...).
		Value(&kind).
		Run()
	return kind, err
}

func newResourceInteractive(s survey) error {
	if len(s.Resources) == 0 {
		fmt.Println("Every resource in generator_config.yml already has a package.")
		return nil
	}

	var chosen candidate
	opts := make([]huh.Option[candidate], 0, len(s.Resources))
	for _, c := range s.Resources {
		opts = append(opts, huh.NewOption(fmt.Sprintf("%-24s %s", c.Name, c.Endpoint), c))
	}
	if err := huh.NewSelect[candidate]().
		Title("Which resource?").
		Description("Has a generated schema, has no package yet.").
		Options(opts...).
		Value(&chosen).
		Run(); err != nil {
		return err
	}

	label := titleWords(chosen.Name)
	if err := huh.NewInput().
		Title("Label").
		Description("How the resource is named in diagnostics: \"Sign-In Rule\", not \"Sign In Rule\".").
		Value(&label).
		Run(); err != nil {
		return err
	}

	withDataSource := chosen.HasDataSource
	if chosen.HasDataSource {
		if err := huh.NewConfirm().
			Title("Include the singular data source?").
			Description("datasource_" + chosen.Name + " exists. It reads the same endpoint, " +
				"so it shares this package.").
			Value(&withDataSource).
			Run(); err != nil {
			return err
		}
	}

	return generateResource(spec{
		Name:         chosen.Name,
		Label:        label,
		Path:         chosen.Endpoint,
		Dir:          "internal/provider/resources",
		NoDataSource: !withDataSource,
	})
}

func newListInteractive(s survey) error {
	if len(s.Lists) == 0 {
		fmt.Println("Every plural data source in generator_config.yml already has a package.")
		return nil
	}

	var chosen candidate
	opts := make([]huh.Option[candidate], 0, len(s.Lists))
	for _, c := range s.Lists {
		opts = append(opts, huh.NewOption(fmt.Sprintf("%-24s %s", c.Name, c.Endpoint), c))
	}
	if err := huh.NewSelect[candidate]().
		Title("Which listing?").
		Description("Has a generated schema, has no package yet.").
		Options(opts...).
		Value(&chosen).
		Run(); err != nil {
		return err
	}

	label := titleWords(chosen.Name)
	if err := huh.NewInput().Title("Label").Value(&label).Run(); err != nil {
		return err
	}

	return generateListDataSource(spec{
		Name:  chosen.Name,
		Label: label,
		Path:  chosen.Endpoint,
		Dir:   "internal/provider/datasources",
	})
}

// interactive reports whether stdin is a terminal. Without this, huh fails deep
// inside its renderer with "could not open a new TTY", which says nothing about
// what to do instead.
//
// term.IsTerminal rather than a ModeCharDevice check on the FileInfo: /dev/null
// is a character device, so `pbgen new < /dev/null` passes that test and then
// fails inside the renderer anyway.
func interactive() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// runList prints the survey without prompting. It is what `pbgen new` would
// offer, and it works without a terminal — useful in CI, and useful as a plain
// view of how much of the migration is left.
func runList(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("list takes no arguments (got %v)", args)
	}

	cfg, err := loadGeneratorConfig(".")
	if err != nil {
		return err
	}
	s := takeSurvey(".", cfg)

	section("Resources waiting", s.Resources)
	section("Plural data sources waiting", s.Lists)

	if len(s.Standalone) > 0 {
		fmt.Printf("\nSingular data sources with no resource (%d) — no template, write by hand:\n",
			len(s.Standalone))
		for _, n := range s.Standalone {
			fmt.Printf("  %s\n", n)
		}
	}

	if len(s.Missing) > 0 {
		fmt.Printf("\nIn generator_config.yml with no generated package (%d):\n", len(s.Missing))
		for _, m := range s.Missing {
			fmt.Printf("  %s\n", m)
		}
		fmt.Println("  -> run `make generate-schemas`; if it persists, a transform dropped it")
	}

	fmt.Printf("\nAlready scaffolded: %d\n", len(s.Done))
	for _, d := range s.Done {
		fmt.Printf("  %s\n", d)
	}
	return nil
}

func section(title string, cs []candidate) {
	fmt.Printf("\n%s (%d):\n", title, len(cs))
	if len(cs) == 0 {
		fmt.Println("  none")
		return
	}
	for _, c := range cs {
		fmt.Printf("  %-24s %s\n", c.Name, c.Endpoint)
	}
}
