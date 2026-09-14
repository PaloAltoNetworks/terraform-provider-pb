// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Registering a scaffolded package is the one edit that falls outside its own
// directory, so pbgen makes it rather than leaving a step to remember.
//
// The regions pbgen owns are marked in the file itself:
//
//	// pbgen:begin resources
//	signinrule.NewResource,
//	// pbgen:end resources
//
// Everything outside a marked region is left alone, and the markers make it
// obvious in the file — and in a diff — which lines are managed. Adding an entry
// by hand inside the markers is fine; it stays sorted with the rest.
const (
	beginMarker = "// pbgen:begin "
	endMarker   = "// pbgen:end "
)

type registration struct {
	Import     string // full import path
	Package    string // signinrule
	Resource   bool   // add to the resources region
	DataSource bool   // add to the dataSources region
}

func registryPath(root string) string {
	return filepath.Join(root, "internal", "provider", "registry.go")
}

// register adds the constructors to internal/provider/registry.go. It is a no-op
// for anything already present, so re-running with --force does not duplicate.
func register(root string, r registration) ([]string, error) {
	path := registryPath(root)
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading registry: %w", err)
	}

	lines := strings.Split(string(src), "\n")
	var added []string

	insert := func(region, line, describe string) error {
		updated, changed, err := insertInRegion(lines, region, line)
		if err != nil {
			return err
		}
		lines = updated
		if changed {
			added = append(added, describe)
		}
		return nil
	}

	if err := insert("imports", strconv.Quote(r.Import), ""); err != nil {
		return nil, err
	}
	if r.Resource {
		entry := r.Package + ".NewResource"
		if err := insert("resources", entry+",", entry); err != nil {
			return nil, err
		}
	}
	if r.DataSource {
		entry := r.Package + ".NewDataSource"
		if err := insert("dataSources", entry+",", entry); err != nil {
			return nil, err
		}
	}

	out, err := format.Source([]byte(strings.Join(lines, "\n")))
	if err != nil {
		return nil, fmt.Errorf("registry did not parse after editing: %w", err)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		return nil, fmt.Errorf("writing registry: %w", err)
	}

	// The import insert reports itself with an empty string; drop it.
	return nonEmpty(added), nil
}

// insertInRegion returns lines with `line` added to the named region, kept
// sorted, and reports whether anything changed.
func insertInRegion(lines []string, region, line string) ([]string, bool, error) {
	begin, end := -1, -1
	for i, l := range lines {
		switch strings.TrimSpace(l) {
		case beginMarker + region:
			begin = i
		case endMarker + region:
			end = i
		}
	}
	switch {
	case begin < 0:
		return nil, false, fmt.Errorf("registry has no %q marker.\n\nAdd it around the block pbgen should manage:\n\t%s%s\n\t...\n\t%s%s",
			beginMarker+region, beginMarker, region, endMarker, region)
	case end < 0:
		return nil, false, fmt.Errorf("registry has %q with no matching %q", beginMarker+region, endMarker+region)
	case end < begin:
		return nil, false, fmt.Errorf("registry has %q before %q", endMarker+region, beginMarker+region)
	}

	body := lines[begin+1 : end]
	for _, l := range body {
		if strings.TrimSpace(l) == line {
			return lines, false, nil // already registered
		}
	}

	entries := make([]string, 0, len(body)+1)
	for _, l := range body {
		if trimmed := strings.TrimSpace(l); trimmed != "" {
			entries = append(entries, trimmed)
		}
	}
	entries = append(entries, line)
	sort.Strings(entries)

	rebuilt := make([]string, 0, len(lines)+1)
	rebuilt = append(rebuilt, lines[:begin+1]...)
	for _, e := range entries {
		rebuilt = append(rebuilt, "\t"+e)
	}
	rebuilt = append(rebuilt, lines[end:]...)

	return rebuilt, true, nil
}

func nonEmpty(in []string) []string {
	out := in[:0]
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
