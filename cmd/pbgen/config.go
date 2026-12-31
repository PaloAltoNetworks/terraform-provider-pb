// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// generator_config.yml already records every endpoint, because the schema
// generator needs them. Reading it here means the endpoint is never typed twice
// — and never typed differently in two places.
type generatorConfig struct {
	Resources   map[string]entry `yaml:"resources"`
	DataSources map[string]entry `yaml:"data_sources"`
}

type entry struct {
	Create *operation `yaml:"create"`
	Read   *operation `yaml:"read"`
	Update *operation `yaml:"update"`
	Delete *operation `yaml:"delete"`
}

type operation struct {
	Path   string `yaml:"path"`
	Method string `yaml:"method"`
}

func loadGeneratorConfig(root string) (generatorConfig, error) {
	var cfg generatorConfig
	raw, err := os.ReadFile(filepath.Join(root, "generator_config.yml"))
	if err != nil {
		return cfg, fmt.Errorf("reading generator_config.yml: %w", err)
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parsing generator_config.yml: %w", err)
	}
	return cfg, nil
}

// candidate is one thing that could be scaffolded.
type candidate struct {
	Name     string // sign_in_rule
	Package  string // signinrule
	Endpoint string // /v1/policy/sign-in/rules
	// HasDataSource reports whether a generated singular data source package
	// exists to go alongside the resource.
	HasDataSource bool
}

// survey is what the interactive command shows: what can be scaffolded, and what
// cannot but probably should be.
type survey struct {
	Resources []candidate
	Lists     []candidate
	// Missing names appear in generator_config.yml with no generated package.
	// That is nearly always a transform having dropped the resource, which the
	// codegen reports only as a WARN line.
	Missing []string
	// Done names are already scaffolded. Shown as a count, so the list reads as
	// progress rather than as an empty menu at the end.
	Done []string
	// Standalone names are singular data sources with no matching resource —
	// read-only entities such as device and user. pbgen has no template for
	// them: the resource template's data source shares the resource's Response
	// and API, and there is nothing to share here.
	//
	// They are reported rather than skipped. A tool that quietly omits work
	// reads as "nothing left to do" when there is.
	Standalone []string
}

// takeSurvey cross-references the config against what is generated and what is
// already implemented.
func takeSurvey(root string, cfg generatorConfig) survey {
	var s survey

	for _, name := range sortedKeys(cfg.Resources) {
		e := cfg.Resources[name]
		pkg := strings.ReplaceAll(name, "_", "")

		if !dirExists(filepath.Join(root, "internal", "generated", "resource_"+name)) {
			s.Missing = append(s.Missing, "resource_"+name)
			continue
		}
		if dirExists(filepath.Join(root, "internal", "provider", "resources", pkg)) {
			s.Done = append(s.Done, name)
			continue
		}
		s.Resources = append(s.Resources, candidate{
			Name:          name,
			Package:       pkg,
			Endpoint:      collectionPath(e),
			HasDataSource: dirExists(filepath.Join(root, "internal", "generated", "datasource_"+name)),
		})
	}

	for _, name := range sortedKeys(cfg.DataSources) {
		e := cfg.DataSources[name]
		// A singular data source reads an item path. Where it pairs with a
		// resource it is scaffolded inside that resource's package, so it is not
		// offered here; where it does not, nothing templates it and it is
		// reported instead. The reliable signal is the path parameter:
		// /v1/users lists, /v1/users/{id} does not.
		if e.Read == nil || strings.Contains(e.Read.Path, "{") {
			if e.Read != nil {
				_, paired := cfg.Resources[name]
				switch {
				case paired:
				case dirExists(filepath.Join(root, "internal", "provider", "datasources", strings.ReplaceAll(name, "_", ""))):
					s.Done = append(s.Done, name)
				default:
					s.Standalone = append(s.Standalone, name)
				}
			}
			continue
		}
		pkg := strings.ReplaceAll(name, "_", "")
		if !dirExists(filepath.Join(root, "internal", "generated", "datasource_"+name)) {
			s.Missing = append(s.Missing, "datasource_"+name)
			continue
		}
		if dirExists(filepath.Join(root, "internal", "provider", "datasources", pkg)) {
			s.Done = append(s.Done, name)
			continue
		}
		s.Lists = append(s.Lists, candidate{
			Name:     name,
			Package:  pkg,
			Endpoint: e.Read.Path,
		})
	}

	return s
}

// collectionPath is the endpoint a resource is created at: the one without a
// path parameter. Read, update and delete all address a single item.
func collectionPath(e entry) string {
	if e.Create != nil && e.Create.Path != "" {
		return e.Create.Path
	}
	// No create (an unusual resource, or a config that omits it): fall back to
	// the read path with its parameter trimmed, which is the collection.
	if e.Read != nil {
		if i := strings.Index(e.Read.Path, "/{"); i > 0 {
			return e.Read.Path[:i]
		}
		return e.Read.Path
	}
	return ""
}

func sortedKeys(m map[string]entry) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
