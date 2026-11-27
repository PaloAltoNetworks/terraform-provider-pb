# Decision: Use the server's dry run for plans

## The problem to solve
`wiki/decisions/use-plan-modification.md` decided that the provider plans every computed attribute itself. Doing that by hand meant the provider had to know what the server does with each field:
- which values it fills in when they are omitted, and with what;
- which values it omits from a read when they equal a default (the "false booleans");
- which fields change when another field changes (`tracking` by `log_level`, for example);
- which combinations it rejects, copied into thousands of lines of `ValidateConfig`.

Every server change could silently break that copy, and it showed up as "Provider produced inconsistent result after apply".

The policy rule endpoints accept `?dryRun=true` on POST and PUT. The server validates and resolves the rule and returns it without saving.

## The decision
Rules whose endpoints support the dry run plan from it, always. The provider keeps no copy of server rules. It keeps only:
- generic machinery that works by path (`internal/core/dryrun.go`);
- shape mapping from the resolved rule to the GET shape (references, urls), which is about whole sections, never about fields inside controls;
- one method per known server gap, each deleted when its gap is fixed.

The mechanics:
- **Plan**: the configuration goes to the dry run. Computed values the configuration leaves out take the resolved value. Configured values stay as written.
- **Apply**: state is the GET. A configured value is kept when the GET equals what the write promised for it. That is how a default the server omits survives.
- **Refresh**: when state and the GET differ, a dry run of the state separates a kept default from drift.
- **Unknown configuration**: when it still holds unknown values, no dry run runs and no computed value is planned. Terraform plans again during apply. For the same reason these resources carry no schema defaults.

## Consequences
- `terraform validate` no longer checks rule logic, because it runs without credentials. `terraform plan` does, using the server's own messages, which name API fields.
- Every plan of a created or changed rule makes a request. A refresh makes one more only for a rule whose state differs from its read.
- After `terraform import`, a configured default the server omits shows one update that changes nothing.
- A gap between the dry run and GET is a server bug. The provider covers it with a named, temporary method instead of field knowledge.

## Which rules use it
- `pb_access_and_data_rule`: first, see its README for the mechanics.
- `pb_security_rule`: see its README for what differs (no gap methods, no schema defaults).
- `pb_customization_rule`: see its README for what differs (no gap methods, and an update replaces each control).
- Sign-in rules wait for the server to add the dry run.

A schema default the spec pairs with `required` is stripped too. The server rejects the omission, so the plan fails with the server's message instead of the provider filling the value in (`pb_security_rule`'s `trusted_certificate_authorities.mode`, `pb_access_and_data_rule`'s `access.user_prompt.mode` and `file_size_limit.unit`).
