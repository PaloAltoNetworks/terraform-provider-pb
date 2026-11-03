---
name: inspect-schema
description: >-
  Answer two questions about a pb API resource before any code is written: can
  an attribute that is computed_optional become plain optional, and is there an
  attribute that makes no sense to manage and should be ignored. Reads the
  cloud-apps handler source to decide, using apispec.yml and the live API as
  support. Use when scaffolding a new resource, when an attribute plans as
  "(known after apply)" forever, when apply fails with "Provider produced
  inconsistent result after apply", or when deciding what to add to
  generator_config.yml ignores.
metadata:
  lifecycle-status: active
  version: "0.0.2"
---

# Inspect a resource's schema

This skill answers **two questions and nothing else**. Do not report anything
that is not an answer to one of them.

> **1. Is any attribute currently `computed_optional` that can become plain
> `optional`?**
>
> **2. Is any attribute one that makes no sense to manage, and should be
> ignored in `generator_config.yml`?**

Both are decisions about the schema. Anything else you notice — cross-field
rules, enum ranges, feature gates — belongs to a later step. Write it in the
task file and move on; do not put it in the answer.

An attribute that is already correct is not a finding. "This is
`computed_optional` and should stay that way" is the expected case, not a
result worth reporting.

## Question 1: can it be plain optional?

An attribute is genuinely optional only if **the handler never puts a value
there on its own**. Omit it and it is absent from the response, always.

**Decide this by reading the handler, not by probing.** A probe tells you what
one request did; the handler tells you what every request will do. Probing a
"minimal" body is especially misleading, because the minimal body usually
dodges the branch that fills the attribute in.

The controls live under
`apps/services/device-service/internal/controllers/mtlsopenapi/handlers/policy/<policy>/controls/`.
Each has two functions, and you need both:

| Function | Direction | What to look for |
| --- | --- | --- |
| `ToDBO` | write | `dto.X.Or(<v>)` — an omitted value is stored as `<v>`. Also bare `= <literal>` in an `else`. |
| `ToDTO` | read | Is the write to `out.X` inside an `if`/`switch`, or at function-body level? |

Four shapes, and only the last is plain optional:

```go
// 1. NOT optional — write-side default
dbo.Recommended = dto.Recommended.Or(false)

// 2. NOT optional — hard-coded default on a branch
if dto.GracePeriodHours.IsSet() { ... } else { dbo.GracePeriod = 4 }

// 3. NOT optional — read sets it unconditionally
out.ShowHomePageButton.SetTo(dbo.PinToToolbar)

// 4. OPTIONAL — read sets it only when the stored value is meaningful
if dbo.Color != "" { out.Color.SetTo(dbo.Color) }
```

Watch for a parent that fills in every child at once. `onboarding_wizard`
builds all eight `steps` whenever `enabled` is true, so configuring one step
returns the other seven — none of them can be plain optional, even though each
looks independently conditional.

Brace depth, not indentation, decides whether a write is conditional. A
`SetTo` inside an `else` is two tabs in but still conditional.

## Question 2: should it be ignored?

| Signal | Example |
| --- | --- |
| `readOnly: true` — server owns it | `metadata.createdBy` |
| Owned by another resource | `positioning` → `pb_policy_positions` |
| Request-time flag, never persisted | `bypassDlpProfileValidation` |
| Derived from other fields on read | `applyOn`, from whether filters exist |
| Computed, no `Default`, second writer | renders `(known after apply)` forever; `UseStateForUnknown` will not help |
| **Rejected outright by the API** | a control that has moved elsewhere and now 4xxs on every write |

That last one is worth probing for directly. A control can be fully described
in the spec and still be unusable — `custom_http_header` and `user_agent` on
`customization_rule` both answer *"this control has migrated to Access & Data
Controls"* on every write. Exposing one offers the practitioner nothing but a
guaranteed apply failure.

## Where the live API still helps

Reading the handler answers question 1. Probe only to confirm a reading you are
unsure of, or to catch these two, which the handler alone will not tell you:

**Which booleans vanish when false.** Set every boolean true, read back; then
false, read back. One that disappears is reported only when true, and every
apply that sets it to false fails with `was cty.False, but now null`. If
omitting it also comes back absent, reject `false` with `core.RejectFalse` (see
`implement-resource-validations`). It is not an answer to either question, so
note it in the task file rather than reporting it.

**Whether the control is reachable at all.** A 4xx on every write is a
question-2 answer.

Get a token in-memory, never write it to disk:

```bash
TOK=$(http --ignore-stdin --form POST "$AUTH_URL" \
  grant_type=client_credentials scope="tsg_id:$TSG" -a "$CID:$CSEC" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
```

Create with a `tf-acc-test-` prefixed name so the sweeper can clean up, read it
back, compare, and delete by exact id.

Two traps, both of which have produced wrong answers here:

- **A failed create proves nothing.** Guessing an enum wrong gives a 4xx that
  looks like a finding. Take enum values from the generated schema, not from
  memory.
- **A grep that finds nothing is not a finding.** Searching a 450-character
  window for `int64validator` missed a `OneOf` spanning 30 lines, and that got
  reported as "no validators". Read the attribute, do not pattern-match near it.

## Answering

Two lists, each entry naming the attribute and the handler line that settles
it. If you could not determine an attribute, say so explicitly rather than
leaving it out.

Then record the findings in the resource's `README.md`. A measurement nobody
wrote down gets re-measured.

## Checklist

- [ ] Every `computed_optional` attribute traced to its `ToDBO`/`ToDTO`
- [ ] Anything not determined is listed as not determined
- [ ] Every candidate for ignoring has a reason
- [ ] Ignores added to `generator_config.yml`, one reason per entry
- [ ] `make generate-schemas` run and the IR diff reviewed
- [ ] Findings written into the resource README
