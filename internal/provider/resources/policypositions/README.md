# pb_policy_positions

Pins the relative order of a **declared subset** of a policy's rules and
sections. One resource per policy.

```hcl
resource "pb_policy_positions" "sign_in" {
  policy_type = "sign-in"

  rule {
    priority = 1
    id       = pb_sign_in_rule.deny_contractors.id
  }

  section {
    priority = 2
    id       = pb_sign_in_section.corp.id

    rule {
      priority = 3
      id       = pb_sign_in_rule.allow_corp.id
    }
  }
}
```

**Blocks, ordered by `priority`.** Blocks rather than a list attribute, so each
entry renders as its own stanza in a plan and `dynamic` works.

`rule` is a **set** and `section` is a **list**, and the difference is visible
in every plan. Block order carries no meaning, so a list of rules would be
matched by index and inserting one would render as every later rule changing
identity. A set matches by content: an inserted rule is an addition and nothing
else moves. A section cannot be a set for the opposite reason — the hash covers
its nested rules, so removing one would make it a different element and the
whole section would render as removed and re-added. Sections are few and rarely
reordered, so index matching costs little there.

`priority` counts across rules and sections together, lowest first, and must run
1..N with no gaps — that is how the API numbers positions, so any other scale is
a value it cannot hold. `Validate` rejects anything else before a request is
sent. The order the blocks appear in does not matter.

**Membership is the nesting.** A rule written inside a section belongs to it.
There is no `section_id` to set and no `type` to state — both are implied, so
neither can be wrong. Moving a rule in or out is moving the block, and nothing else in the plan
stirs:

```
+ rule {
    + id       = "0RL…Q3Z"
    + priority = 5
  }
~ section {
      id = "0SR…SSX"
    - rule {
        - id       = "0RL…Q3Z" -> null
        - priority = 5 -> null
      }
  }
  # (3 unchanged blocks hidden)
```

What nesting does *not* remove is the ordering constraint: a section's rules
must be consecutive in priority immediately after it, because the API keeps each
section as one block. `validateCorrectSectionChildren` still enforces that.

**Priorities are slot labels in state.** The declared priorities are the slots;
whichever id actually occupies a slot live gets that slot's number. A converged
policy writes your own numbers back unchanged, and a rule reordered outside
Terraform comes back carrying a different one, which is the diff.

## The subset model

Only the ids listed here are managed. `Read` filters the live policy
down to those ids, so a rule the configuration does not mention is left where it
is and never appears as drift. That is what lets a policy be adopted
incrementally rather than all at once.

Membership as well as order. Write a rule inside a `section` block to move it
there, move the block out to bring it back to top level. This is the only way to
do it: `pb_sign_in_rule.section` is read-only and the rule has no positioning
attribute, so without this the configuration would be unreachable.

## Things worth knowing

**Membership and order are one pass, not two.** The API applies a batch
sequentially, so by the time a move says "after `a` in section `S`", the move
that put `a` in `S` has already been applied. Every transition — into a section,
between sections, back to top level — is the same move with a different
`sectionId`.

**The first item in each container is only moved when its container is wrong.**
Otherwise moves chain: the second declared item goes after the first, the third
after the second. Hoisting the first to `top` would drag the managed block above
any unmanaged rules sharing the container, which is the interference the subset
model avoids — so that happens only when the item has to change container and
there is no declared sibling to anchor on yet.

**No `items_updated` attribute.** How many items an apply moved is an outcome of
that apply, not a property of the policy, and no API field can re-read it — so
it would sit in state asserting something about an event in the arbitrary past.
It goes to `tflog.Debug` instead.

**A no-op apply issues no moves.** `Converged` checks the declared ids against
the live order first. Without it every apply would write an audit event per rule.

**A reorder rebuilds the whole chain.** When something has moved, every item
after the first in its container gets a move, not just the ones out of place. Computing a
minimal edit is possible — longest increasing subsequence over the live order —
and is deliberately left for later. The practical limit is the API's cap of 100
moves per atomic request; past that the resource errors rather than splitting
across calls, because two calls are two transactions and a failure between them
would leave the policy half-reordered.

**Sections carry their rules.** Moving a section moves its whole block, which is
why a section's rules must be *consecutive in priority* immediately after it.
Nesting fixes membership but not numbering: a section at priority 2 whose rule
is at 5, with other rules at 3 and 4, splits the section. `Validate` rejects it.

**Do not run this in parallel with rule writes.** The API rejects concurrent
policy writes: the API fails some concurrent rule creates. Referencing rule ids from the blocks gives
Terraform the dependency edge it needs to order them, which the example above
does deliberately — a hardcoded id string would not. Use `-parallelism=1` when
in doubt.

**Import adopts the whole policy.** The id is the policy type:

    terraform import pb_policy_positions.sign_in sign-in

Every item comes back as a block carrying the server's own position, section
membership preserved. The baseline rule is excluded — the API refuses to move it, so
importing it would produce a configuration that fails on the first apply.

There is no way to import a *subset*, because nothing server-side records which
ids someone chose to manage. Delete the blocks you do not want; the next plan
shows exactly which items stop being managed, and nothing moves as a result.

**Delete is a no-op.** Removing the resource stops Terraform managing the order.
The rules keep the positions they have; there is no earlier arrangement to
restore.

## Not yet implemented

A warning listing live rules that Terraform does not manage, as a migration aid.
It was blocked on recognising the baseline rule, which can never be managed and
would otherwise be named on every plan forever; `TrailingBaselineID` now does
that, so the blocker is gone. Tracked separately.

A minimal edit rather than a full chain rebuild — longest increasing subsequence
over the live order — which would also stop unmanaged rules being displaced by
moves that were already satisfied.
