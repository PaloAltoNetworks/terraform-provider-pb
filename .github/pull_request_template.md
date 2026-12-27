## Jira

TW-

## What and why

<!-- What changes for someone writing Terraform, and why. When it helps, show a small HCL snippet and the plan output or API request before and after. -->

## How it was tested

<!-- Unit tests, acceptance tests (which resources, which tenant), manual plan/apply/import. Say what was skipped and why. -->

## Checklist

- [ ] Changelog entry added with `changie new`, or the change isn't user-facing
- [ ] `make generate` run, so `docs/` matches the schema
- [ ] If the schema changed or a new one was added: verified it matches the actual API behavior (optional vs computed, defaults, validations)
- [ ] If this breaks existing configs or state, it is explained above and the changie entry is `breaking`
