---
name: inspect-schema
description: >-
  Decide which attributes of a pb API resource Terraform should manage, before
  any code is written. Reads apispec.yml, the cloud-apps handler source, and
  probes the live API to find attributes that are read-only, derived, owned by
  another resource, request-time only, or described wrongly in the spec. Use
  when scaffolding a new resource, when an attribute plans as "(known after
  apply)" forever, when apply fails with "Provider produced inconsistent result
  after apply", or when deciding what to add to generator_config.yml ignores.
metadata:
  lifecycle-status: active
  version: "0.0.1"
---

# Inspect a resource's schema

Work out what Terraform can actually manage before writing conversions. Every
hour here saves a day of chasing an attribute that was never going to settle.

## Three sources, in this order

**1. `apispec.yml`** is the customer contract. Generate from it and nothing
else. What staging happens to serve behind a stale spec does not matter — if
the spec is wrong, the spec gets fixed.

**2. cloud-apps handler source** tells you what the spec cannot. The read and
write shapes often differ in ways the spec hides, because
`scripts/transforms/align_read_shapes.py` rewrites read schemas to match write
ones. Take the real types from
`apps/services/device-service/internal/controllers/mtlsopenapi/generated/oas_schemas_gen.go`
and the behaviour from the handlers under `handlers/policy/`.

**3. The live API** settles anything the first two leave ambiguous. Probe it.

## What to look for

| Signal | What it means | Action |
| --- | --- | --- |
| `readOnly: true` | Server owns it | Ignore in `generator_config.yml` |
| Request-time flag, never persisted | e.g. `bypassDlpProfileValidation` | Ignore |
| Derived from other fields on read | e.g. `applyOn` from whether filters exist | Ignore, set it in `body.go` |
| Expanded on read, id on write | e.g. `dlpProfileId` → `{id, name}` | Keep the id, fold at decode |
| Owned by another resource | e.g. `positioning` → `pb_policy_positions` | Ignore |
| Computed, no `Default`, second writer | Renders `(known after apply)` every plan and `UseStateForUnknown` will not help | Ignore |

## Probing

Get a token in-memory, never write it to disk:

```bash
TOK=$(http --ignore-stdin --form POST "$AUTH_URL" \
  grant_type=client_credentials scope="tsg_id:$TSG" -a "$CID:$CSEC" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
```

Create with a `tf-acc-test-` prefixed name so the sweeper can clean up, read it
back, and compare. Delete by exact id when done.

Three things worth measuring every time, because the spec lies about all three:

**Does the API honour each `Default`?** Send a body omitting the field, read it
back. On `pb_access_and_data_rule`, 11 of 13 were honoured and 2 were not — and
a `Default` the API ignores means the plan holds a value the state never gets.

**Which booleans vanish when false?** Set every boolean true, read back. Then
set them false and read back. Any that disappear are reported only when true,
and absence has to be reconstructed at decode or every apply fails with
`was cty.False, but now null`. Nine of 37 behaved this way.

**Does the spec pre-empt the handler?** A constraint can be enforced at decode
(ogen, from the spec) rather than in Go. Those are already in the generated
schema and need no provider work. `minProperties: 1` on a control object,
`maxItems`, enums and `pattern` on scalars all land this way.

## Writing it down

Record findings in `API_REQUESTS.md` when the API is wrong and should change,
and in the resource's `README.md` when the provider has to compensate. A
measurement nobody wrote down gets re-measured.

## Checklist

- [ ] Every `readOnly` attribute is ignored or deliberately kept
- [ ] Read and write shapes compared against cloud-apps, not just the spec
- [ ] Every `Default` probed
- [ ] Every boolean probed true and false
- [ ] Ignores added to `generator_config.yml` with a reason per entry
- [ ] `make generate-schemas` run and the IR diff reviewed
