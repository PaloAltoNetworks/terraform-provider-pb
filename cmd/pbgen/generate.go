// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"embed"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"text/template"
)

//go:embed templates
var templates embed.FS

type spec struct {
	Name         string // snake_case, e.g. sign_in_rule
	Label        string // "Sign-In Rule"
	Path         string // /v1/policy/sign-in/rules
	Dir          string // internal/provider/resources
	Force        bool
	NoDataSource bool
}

// data is what the templates see.
type data struct {
	Name       string // sign_in_rule
	Package    string // signinrule
	Prefix     string // SignInRule
	Label      string // Sign-In Rule
	TypeName   string // prismabrowser_sign_in_rule
	Path       string // /v1/policy/sign-in/rules
	Module     string // github.com/PaloAltoNetworks/terraform-provider-prismabrowser
	GenPackage string // resource_sign_in_rule
	DSPackage  string // datasource_sign_in_rule
	DataSource bool
	PackageDir string // internal/provider/resources/signinrule

	// PlanAttrs are the attributes ModifyPlan can settle; see schema.go. Empty
	// means no plan.go and no ModifyPlan — a resource with nothing
	// Optional+Computed has nothing to predict.
	PlanAttrs           []attribute
	NeedsGen            bool
	NeedsFrameworkTypes bool
}

const module = "github.com/PaloAltoNetworks/terraform-provider-prismabrowser"

func generateResource(o spec) error {
	d, err := build(o, "resource_"+o.Name, "datasource_"+o.Name)
	if err != nil {
		return err
	}

	// The schema is derived from the OpenAPI spec. Refusing to scaffold without
	// it is what keeps anyone from hand-writing one.
	if !dirExists(filepath.Join("internal", "generated", d.GenPackage)) {
		return fmt.Errorf("internal/generated/%s does not exist.\n\n"+
			"The schema and model come from the OpenAPI spec, not from here. Add the\n"+
			"endpoints to generator_config.yml and run:\n\n"+
			"    make generate-schemas\n\n"+
			"If the package still does not appear, a transform dropped the resource — the\n"+
			"generator skips the entire resource when it meets a oneOf or an untyped\n"+
			"property, and says so only in a WARN line", d.GenPackage)
	}

	d.DataSource = !o.NoDataSource && dirExists(filepath.Join("internal", "generated", d.DSPackage))
	if !o.NoDataSource && !d.DataSource {
		fmt.Printf("note: internal/generated/%s does not exist, skipping the singular data source\n", d.DSPackage)
	}

	attrs, err := planAttributes(filepath.Join("internal", "generated", d.GenPackage), d.Prefix)
	if err != nil {
		return err
	}
	d.PlanAttrs = attrs
	for _, a := range attrs {
		if strings.HasPrefix(a.Type, "gen.") {
			d.NeedsGen = true
		} else {
			d.NeedsFrameworkTypes = true
		}
	}

	files := []string{
		"README.md", "types.go", "client.go", "schema.go", "body.go", "state.go",
		"resource.go", "schema_test.go", "body_test.go", "state_test.go", "resource_test.go",
	}
	if len(d.PlanAttrs) > 0 {
		files = append(files, "plan.go")
	}
	if d.DataSource {
		files = append(files, "datasource.go")
	}

	if err := writeAll("templates/resource", files, d, o.Force); err != nil {
		return err
	}

	added, err := register(".", registration{
		Import:     module + "/internal/provider/resources/" + d.Package,
		Package:    d.Package,
		Resource:   true,
		DataSource: d.DataSource,
	})
	if err != nil {
		return err
	}
	reportRegistration(added)

	// plan.go comes after schema.go: whether an attribute keeps Computed is
	// what decides whether its helper should exist at all.
	todo := []string{
		"types.go     the wire shapes",
		"schema.go    what the generator got wrong",
		"body.go      plan -> request",
		"state.go     response -> state",
	}
	if len(d.PlanAttrs) > 0 {
		todo = append(todo, "plan.go      what the provider can predict")
	}
	var steps strings.Builder
	for _, t := range todo {
		fmt.Fprintf(&steps, "         %s/%s\n", d.PackageDir, t)
	}

	fmt.Printf(`
Scaffolded %s

Next:
  1. Work through the TODOs, in this order:
%s  2. Fill in the tests. They fail until you do, on purpose.
  3. Add examples/resources/%s/resource.tf, then: make generate

CONTRIBUTING.md has the reasoning behind each step.
`, d.PackageDir, steps.String(), d.TypeName)

	return nil
}

func reportRegistration(added []string) {
	if len(added) == 0 {
		return
	}
	fmt.Println("  registered in internal/provider/registry.go:")
	for _, a := range added {
		fmt.Println("    " + a)
	}
}

func generateListDataSource(o spec) error {
	d, err := build(o, "datasource_"+o.Name, "")
	if err != nil {
		return err
	}
	if !dirExists(filepath.Join("internal", "generated", d.GenPackage)) {
		return fmt.Errorf("internal/generated/%s does not exist; run make generate-schemas", d.GenPackage)
	}

	if err := writeAll("templates/listdatasource", []string{"README.md", "datasource.go"}, d, o.Force); err != nil {
		return err
	}

	added, err := register(".", registration{
		Import:     module + "/internal/provider/datasources/" + d.Package,
		Package:    d.Package,
		DataSource: true,
	})
	if err != nil {
		return err
	}
	reportRegistration(added)

	fmt.Printf(`
Scaffolded %s

Next:
  1. Work through the TODOs in %s/datasource.go — chiefly the filters
     the schema carries and the row mapping.
  2. Add examples/data-sources/%s/data-source.tf, then: make generate
`, d.PackageDir, d.PackageDir, d.TypeName)

	return nil
}

func build(o spec, genPackage, dsPackage string) (data, error) {
	if o.Name == "" {
		return data{}, fmt.Errorf("name is required")
	}
	if o.Name != strings.ToLower(o.Name) || strings.ContainsAny(o.Name, " -") {
		return data{}, fmt.Errorf("name must be lower snake_case, got %q", o.Name)
	}

	pkg := strings.ReplaceAll(o.Name, "_", "")
	prefix := camel(o.Name)
	label := o.Label
	if label == "" {
		label = titleWords(o.Name)
	}

	return data{
		Name:       o.Name,
		Package:    pkg,
		Prefix:     prefix,
		Label:      label,
		TypeName:   "prismabrowser_" + o.Name,
		Path:       o.Path,
		Module:     module,
		GenPackage: genPackage,
		DSPackage:  dsPackage,
		PackageDir: filepath.Join(o.Dir, pkg),
	}, nil
}

// titleWords turns sign_in_rule into "Sign In Rule", a serviceable default for
// the label that appears in diagnostics. Pass --label for anything with
// punctuation or an acronym in it.
func titleWords(snake string) string {
	parts := strings.Split(snake, "_")
	for i, p := range parts {
		if p == "" {
			continue
		}
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, " ")
}

func camel(snake string) string {
	var b strings.Builder
	for _, part := range strings.Split(snake, "_") {
		if part == "" {
			continue
		}
		b.WriteString(strings.ToUpper(part[:1]))
		b.WriteString(part[1:])
	}
	return b.String()
}

func writeAll(templateDir string, files []string, d data, force bool) error {
	if dirExists(d.PackageDir) && !force {
		return fmt.Errorf("%s already exists; pass --force to overwrite", d.PackageDir)
	}
	if err := os.MkdirAll(d.PackageDir, 0o755); err != nil {
		return err
	}

	for _, name := range files {
		rendered, err := render(templateDir+"/"+name+".tmpl", d)
		if err != nil {
			return fmt.Errorf("rendering %s: %w", name, err)
		}
		if strings.HasSuffix(name, ".go") {
			formatted, err := format.Source(rendered)
			if err != nil {
				// Write it anyway: an unformattable template is a bug in pbgen,
				// and seeing the output is how it gets fixed.
				fmt.Fprintf(os.Stderr, "warning: generated %s does not parse: %v\n", name, err)
			} else {
				rendered = formatted
			}
		}
		out := filepath.Join(d.PackageDir, name)
		if err := os.WriteFile(out, rendered, 0o644); err != nil {
			return err
		}
		fmt.Println("  created", out)
	}
	return nil
}

func render(path string, d data) ([]byte, error) {
	raw, err := templates.ReadFile(path)
	if err != nil {
		return nil, err
	}
	t, err := template.New(filepath.Base(path)).Parse(string(raw))
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, d); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}
