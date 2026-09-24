# Decision: Use pbgen as the resource generator

## The problem to solve
A new collaborator who wants to contribute to this project for the first time should find a welcoming code-base, easy to follow, and not having to resort to AI agents to "just do their work".
The `terraform-plugin-framework` is a relatively new framework. It is a very complex framework, and very specific to the terraform ecosystem which some collaboratos may have little familiarity with.
There are skills which should help, but they don't cover some very important aspects around resource development (such as plan-modification)
The goal- to have a structured codebase and a clear pattern for how and where new changes are made.

## The decision
Use a generator (with go:embed) so that creating a new resource will generate all the necessary files around that resource.
This gives a new collaborator a sense of scope about the work that needs to be done.