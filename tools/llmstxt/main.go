// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

// Command llmstxt builds llms.txt (an index) and llms-full.txt (every page in
// one file) from the generated docs, so users can hand the docs to an AI agent.
package main

import (
	_ "embed"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed header.md
var header string

const rawBase = "https://raw.githubusercontent.com/PaloAltoNetworks/terraform-provider-pb/main/docs/"

type page struct {
	rel, title, description, body string
}

type group struct {
	heading, dir string
}

var groups = []group{
	{"Guides", "guides"},
	{"Resources", "resources"},
	{"Data sources", "data-sources"},
	{"Actions", "actions"},
}

func main() {
	docs := flag.String("docs", "docs", "the generated docs directory")
	out := flag.String("out", ".", "where to write llms.txt and llms-full.txt")
	flag.Parse()

	index, err := read(*docs, "index.md")
	if err != nil {
		log.Fatal(err)
	}

	var short, full strings.Builder
	short.WriteString("# Prisma Browser Terraform provider\n\n")
	fmt.Fprintf(&short, "> %s\n\n", index.description)
	short.WriteString("Every page in one file: https://raw.githubusercontent.com/PaloAltoNetworks/terraform-provider-pb/main/llms-full.txt\n\n")
	fmt.Fprintf(&short, "- [%s](%s%s): %s\n\n", index.title, rawBase, index.rel, index.description)

	full.WriteString(header)
	full.WriteString("\n---\n\n" + index.body)

	for _, g := range groups {
		pages, err := readDir(*docs, g.dir)
		if err != nil {
			log.Fatal(err)
		}
		if len(pages) == 0 {
			continue
		}
		fmt.Fprintf(&short, "## %s\n\n", g.heading)
		for _, p := range pages {
			line := fmt.Sprintf("- [%s](%s%s)", p.title, rawBase, p.rel)
			if p.description != "" {
				line += ": " + p.description
			}
			short.WriteString(line + "\n")
			full.WriteString("\n---\n\n" + p.body)
		}
		short.WriteString("\n")
	}

	write(filepath.Join(*out, "llms.txt"), short.String())
	write(filepath.Join(*out, "llms-full.txt"), full.String())
}

func readDir(docs, dir string) ([]page, error) {
	files, err := filepath.Glob(filepath.Join(docs, dir, "*.md"))
	if err != nil {
		return nil, err
	}
	sort.SliceStable(files, func(i, j int) bool {
		return rank(files[i]) < rank(files[j]) || (rank(files[i]) == rank(files[j]) && files[i] < files[j])
	})
	var pages []page
	for _, f := range files {
		p, err := read(docs, filepath.Join(dir, filepath.Base(f)))
		if err != nil {
			return nil, err
		}
		pages = append(pages, p)
	}
	return pages, nil
}

// Guides are listed in reading order; any guide not named here follows, alphabetically.
var guideOrder = []string{
	"getting-started.md",
	"how-the-provider-works.md",
	"choose-what-terraform-manages.md",
	"import-existing-configuration.md",
	"publish-and-ci-cd.md",
	"best-practices.md",
	"troubleshooting.md",
}

func rank(file string) int {
	for i, name := range guideOrder {
		if filepath.Base(file) == name {
			return i
		}
	}
	return len(guideOrder)
}

func read(docs, rel string) (page, error) {
	b, err := os.ReadFile(filepath.Join(docs, rel))
	if err != nil {
		return page{}, err
	}
	front, body := split(string(b))
	p := page{rel: filepath.ToSlash(rel), body: strings.TrimSpace(body) + "\n"}
	p.title, p.description = parseFront(front)
	return p, nil
}

func split(s string) (front, body string) {
	if !strings.HasPrefix(s, "---\n") {
		return "", s
	}
	end := strings.Index(s[4:], "\n---\n")
	if end < 0 {
		return "", s
	}
	return s[4 : 4+end], s[4+end+5:]
}

func parseFront(front string) (title, description string) {
	lines := strings.Split(front, "\n")
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		switch {
		case strings.HasPrefix(l, "page_title:"):
			title = strings.Trim(strings.TrimSpace(strings.TrimPrefix(l, "page_title:")), `"`)
		case strings.HasPrefix(l, "description:"):
			v := strings.TrimSpace(strings.TrimPrefix(l, "description:"))
			if v != "|-" && v != "|" {
				description = strings.Trim(v, `"`)
				continue
			}
			var parts []string
			for i+1 < len(lines) && strings.HasPrefix(lines[i+1], "  ") {
				i++
				if t := strings.TrimSpace(lines[i]); t != "" {
					parts = append(parts, t)
				}
			}
			description = strings.Join(parts, " ")
		}
	}
	return title, description
}

func write(path, content string) {
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		log.Fatal(err)
	}
}
