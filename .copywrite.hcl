schema_version = 1

project {
  license          = "MPL-2.0"
  copyright_holder = "Palo Alto Networks, Inc."
  copyright_year   = 2026

  header_ignore = [
    # examples used within documentation (prose)
    "examples/**",

    # the getting-started template users download from the guide
    "deploy/registry/getting-started/**",

    # GitHub issue template configuration
    ".github/ISSUE_TEMPLATE/*.yml",

    # golangci-lint tooling configuration
    ".golangci.yml",

    # GoReleaser tooling configuration
    ".goreleaser.yml",

    # changie tooling configuration and its changelog entries
    ".changie.yaml",
    ".changes/**",

    "apispec.yml",
  ]
}
