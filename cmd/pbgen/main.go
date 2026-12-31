// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Command pbgen scaffolds a resource or data source package.
//
// It writes the same set of files every time, already compiling, with a TODO at
// each point that needs a decision. The generated tests fail until they are
// filled in — deliberately: a scaffold that passes CI while empty is how a
// half-finished resource gets merged.
//
//	pbgen resource sign_in_rule --path /v1/policy/sign-in/rules
//	pbgen list-datasource sign_in_rules --base /v1/policy/sign-in
//
// Run `make generate-schemas` first. pbgen refuses to scaffold a resource whose
// generated schema package does not exist, because the schema is derived from
// the OpenAPI spec and must never be hand-written.
package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "pbgen: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return fmt.Errorf("no command given")
	}

	switch args[0] {
	case "new":
		return runNew(args[1:])
	case "list":
		return runList(args[1:])
	case "resource":
		return runResource(args[1:])
	case "list-datasource":
		return runListDataSource(args[1:])
	case "help", "-h", "--help":
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `pbgen scaffolds a resource or data source package.

Usage:
  pbgen new                                          interactive; pick from a list
  pbgen list                                         what is left to scaffold
  pbgen resource <name> --path <endpoint> [flags]
  pbgen list-datasource <name> --base <endpoint> [flags]

'pbgen new' reads generator_config.yml and the filesystem to work out what can be
scaffolded, so there is nothing to type but the label. Use the flag form in
scripts and CI, where there is no terminal.

  <name> is the Terraform type without the pb_ prefix, in snake_case:
  sign_in_rule gives prismabrowser_sign_in_rule in internal/provider/resources/signinrule.

Run 'pbgen resource -h' for the flags.
`)
}

func runResource(args []string) error {
	fs := flag.NewFlagSet("resource", flag.ContinueOnError)
	path := fs.String("path", "", "API endpoint for the collection, e.g. /v1/policy/sign-in/rules (required)")
	label := fs.String("label", "", "human name used in diagnostics, e.g. \"Sign-In Rule\" (default: derived from <name>)")
	dir := fs.String("dir", "internal/provider/resources", "directory to create the package in")
	force := fs.Bool("force", false, "overwrite an existing package")
	noDataSource := fs.Bool("no-datasource", false, "skip the singular data source")

	name, err := parseWithName(fs, args)
	if err != nil {
		return err
	}
	if *path == "" {
		return fmt.Errorf("--path is required: the API endpoint the resource lives at")
	}

	return generateResource(spec{
		Name:         name,
		Label:        *label,
		Path:         *path,
		Dir:          *dir,
		Force:        *force,
		NoDataSource: *noDataSource,
	})
}

func runListDataSource(args []string) error {
	fs := flag.NewFlagSet("list-datasource", flag.ContinueOnError)
	base := fs.String("base", "", "API endpoint the listing reads, e.g. /v1/policy/sign-in (required)")
	label := fs.String("label", "", "human name used in diagnostics (default: derived from <name>)")
	dir := fs.String("dir", "internal/provider/datasources", "directory to create the package in")
	force := fs.Bool("force", false, "overwrite an existing package")

	name, err := parseWithName(fs, args)
	if err != nil {
		return err
	}
	if *base == "" {
		return fmt.Errorf("--base is required: the API endpoint the listing reads")
	}

	return generateListDataSource(spec{
		Name:  name,
		Label: *label,
		Path:  *base,
		Dir:   *dir,
		Force: *force,
	})
}

// parseWithName pulls the <name> argument out from among the flags. Go's flag
// package stops parsing at the first non-flag, so without this the name has to
// come last — which is the opposite of how these commands read.
func parseWithName(fs *flag.FlagSet, args []string) (string, error) {
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		return "", fmt.Errorf("expected a <name>")
	}
	name := rest[0]
	if err := fs.Parse(rest[1:]); err != nil {
		return "", err
	}
	if fs.NArg() != 0 {
		return "", fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return name, nil
}
