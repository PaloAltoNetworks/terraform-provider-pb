# `pb_policy_positions` — API handler validations

Handler-logic validations only. Spec-level constraints are excluded.

The provider calls `PATCH /v1/policy/{type}/positions` with a `moves` array
(`policypositions/client.go:72`), so **section 1 is the one that applies**. The PUT
endpoint takes a complete `positions` array instead; its validations are in section 2 for
completeness.

**The provider's schema is `policy_type` plus `rule` (set) and `section` (list) blocks,
each carrying `id` and `priority`.** Section membership is expressed by *nesting* a `rule`
block inside a `section` block — there is no `section_id`, no anchor, no `position`
keyword. The provider derives the API's anchor-based moves from the declared priority
order. That makes most of the handler's per-move validations structurally unreachable.

Source: `handlers/policy/policy_patch_positions.go`, `policy_put_positions.go`.

## Category legend

| Category | Meaning |
|---|---|
| **declarative** | Expressible with `resourcevalidator` via `ConfigValidators` — all presence-based. |
| **imperative** | Needs hand-written `ValidateConfig`: conditioned on a value, length, or contents. |
| **impossible** | Cannot be done in the provider — config validation runs offline with no API client. |
| **n/a** | Unreachable: the provider's schema cannot express the offending input, or the provider constructs that part of the request itself. |
| *(empty)* | Not sure. |

Verification status is separate: `[ ]` means not yet confirmed against the live API.

**Note:** this resource already implements `ValidateConfig`
(`policypositions/resource.go:209`), plus a pre-request `Validate` in `moves.go:32`. Rows
already covered are marked ✅.

---

## 1. PATCH `/positions` — the path the provider uses

### Request shape

| # | Category | Validation | Message | Covered |
|---|---|---|---|---|
| [ ] | imperative | `moves` must not be empty | `moves array must not be empty` | ✅ `moves.go:34` (`positions must not be empty`) |

Not declarative: blocks with no entries decode to an *empty* collection rather than null,
so `AtLeastOneOf(rule, section)` would not fire reliably.

### Subject

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | impossible | The default (baseline) rule cannot be moved | `Default rule <id> cannot be moved` |
| [ ] | n/a | `subject.type` must match the actual entity type of `subject.id` | `subject.type mismatch: id <id> is a <actual>` |

The type mismatch is n/a because the provider sets `Type` from which block the id was
written in (`moves.go:22-24`) — a practitioner cannot state a type, so cannot state a wrong
one. It would only fire if the practitioner put a *section* id inside a `rule` block, and
detecting that needs the server.

### Anchor — all n/a

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | n/a | `anchor` required when `position` is `before`/`after` | `anchor is required when position is 'before' or 'after'` |
| [ ] | n/a | `anchor` forbidden when `position` is `top`/`bottom` | `anchor must not be provided when position is 'top' or 'bottom'` |
| [ ] | n/a | A default rule cannot be used as an anchor | `Default rule <id> cannot be used as an anchor` |
| [ ] | n/a | `target.anchor.type` must match the anchor id's actual type | `target.anchor.type mismatch: id <id> is a <actual>` |
| [ ] | n/a | A subject cannot be its own anchor | `Subject <id> cannot be its own anchor` |
| [ ] | n/a | A section cannot be anchored to one of its own child rules | `Anchor <anchorId> is a child of the moving section <subjectId>` |
| [ ] | n/a | The anchor must sit in the requested container | `Anchor <id> is not in the requested container (section "<a>" vs "<b>")` |

Anchors are a provider-internal construct here: the practitioner writes priorities, and the
provider computes anchor-based moves from them. A practitioner cannot author an invalid
anchor. If any of these ever fire in practice it is a **provider bug in move construction**,
not bad user input — which makes them worth probing during verification precisely because a
failure would point back at our own code.

### Resulting-order invariants

| # | Category | Validation | Message | Covered |
|---|---|---|---|---|
| [ ] | n/a | A rule may not reference a section that appears later in the list | `Rule <ruleId> references section <sectionId> which appears later in the list` | — |
| [ ] | imperative | All rules of a section must be contiguous | `Rules for section <sectionId> are not contiguous` | ✅ `moves.go:48` `validateCorrectSectionChildren` |

Forward references are n/a: nesting makes a rule's section its parent block, so a rule can
never precede its own section in the flattened order the provider emits.

Contiguity *is* reachable, because the practitioner assigns priorities by hand and can
interleave a top-level rule's priority into the middle of a section's run. `moves.go`
already rejects that.

### Provider-specific rules with no API counterpart

| # | Category | Validation | Covered |
|---|---|---|---|
| [ ] | imperative | `priority` must run `1..N` with no gaps and no duplicates, counting rules and sections together | ✅ `resource.go:209` → `ValidateSequentialPriority` |
| [ ] | imperative | No id may be listed more than once across all blocks | ✅ `moves.go:39` |
| [ ] | imperative | At most `MaxMoves = 100` items in one PATCH (splitting would break atomicity) | `moves.go:10` — constant defined; confirm it is enforced |

The last row is worth checking: `MaxMoves` is declared but I did not confirm a check
against it in `Validate`. If it is unenforced, a 101-item configuration fails at apply with
a server error rather than at plan.

## 2. PUT `/positions` — complete-array replacement (not used by the provider)

Listed for completeness. All n/a *as written*, since the provider never calls PUT; the
category in brackets is what each would be if it did.

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | n/a *(imperative)* | `positions` must not be empty | `Positions array must not be empty` |
| [ ] | n/a *(imperative)* | No duplicate ids in the array | `Duplicate ID: <id>` |
| [ ] | n/a *(impossible)* | Every id must be well-formed | `Invalid ID: <id>` |
| [ ] | n/a *(impossible)* | Every `sectionId` must be well-formed | `Invalid section ID: <id>` |
| [ ] | n/a *(impossible)* | The array must be **complete** — every existing rule and section must appear | typed `INCOMPLETE_ARRAY` with `missingRules` / `missingSections` |
| [ ] | n/a *(imperative)* | All rules of a section must be contiguous | typed `CONTIGUITY_VIOLATION` |
| [ ] | n/a *(impossible)* | A rule may not reference a section absent from the array | `Rule <r> references section <s> which does not exist in the array` |
| [ ] | n/a *(imperative)* | A rule may not reference a section appearing later in the array | `Rule <r> references section <s> which appears later in the array` |
| [ ] | n/a *(impossible)* | The baseline rule cannot be assigned to a section | `Baseline rule <id> cannot be assigned to a section` |
| [ ] | n/a *(impossible)* | The baseline rule must stay last | `Baseline rule <id> must remain at the end of the positions array` |

The completeness requirement is the reason the provider uses PATCH at all: this resource
deliberately manages only a declared subset of a policy's order, which a complete-array PUT
cannot express.

## 3. Typed error envelopes

Unlike the rule and section endpoints, the positions endpoints return **discriminated**
error codes rather than a plain `VALIDATION_ERROR`:

- `VALIDATION_ERROR` — the generic case
- `CONTIGUITY_VIOLATION` — carries `details.sectionId` and `details.ruleIds`
- `INCOMPLETE_ARRAY` — carries `details.missingRules` and `details.missingSections`
- `FIELD_VALIDATION_ERROR` — per-move field path plus the move's index

Defined in `handlers/apierror.go:23-35`. Not a validation, but worth capturing the exact
JSON during verification — the provider's error surfacing may want to use the structured
details rather than the flat message.

## 4. Other

| # | Category | Validation | Message |
|---|---|---|---|
| [ ] | impossible | Sign-in positions are EA-gated → **403** | `This endpoint is not yet available` |
| [ ] | impossible | Concurrent reorder → **409** | — |
| [ ] | n/a | Duplicate JSON keys in the body are rejected | — |

---

## Summary

| Category | Count |
|---|---|
| declarative | 0 |
| imperative | 6 (5 already implemented) |
| impossible | 4 |
| n/a | 20 |

Nothing is declarative, and this resource is already the best-validated of the four: the
existing `ValidateConfig` plus `moves.Validate` cover emptiness, duplicate ids, section
contiguity and the `1..N` priority sequence. The only possible gap is whether `MaxMoves`
is actually enforced.

The large n/a count reflects a deliberate design choice rather than missing coverage. By
exposing *priorities and nesting* instead of the API's *anchors and positions*, the schema
makes a whole class of invalid requests unrepresentable — which is a stronger guarantee
than validating them would be. The flip side is that if one of those anchor errors ever
comes back from the API, it indicts the provider's move construction, not the practitioner.
