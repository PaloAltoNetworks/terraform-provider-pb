# Decision: Use changie

## The problem to solve
The Prisma Browser Terraform provider needs a tool which provides the following:
- Automated CHANGELOG
- Automated Release notes
- Still leaves room for manual editting
- Have an informative CHANGELOG & release notes

## The decision
Use changie for documenting changes. Collaborators should run `changie new` when their PR is ready, and changes pile up in `changes/unreleased/`
Running `changie batch` will take all those changes and write them into a single "change" record (for example- ".changes/v<version>.md")
When pushing a new tag to origin, the `.github/workflows/release.yml` workflow will expect the tag to be named `v*` and that a matching change within `changes/` exist. For example, if we push tag `v1.2.3`, it will look for a file called `changes/v1.2.3` and use it for release notes.