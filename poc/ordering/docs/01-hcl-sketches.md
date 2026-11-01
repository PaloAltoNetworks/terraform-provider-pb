# Ordering PoC — Phase 0: HCL sketches and usability review

This document is the gate before any Go code is written. It shows what the `.tf` file looks like under each candidate option, and how `terraform plan` renders the edits people actually make. It then scores usability and lists the API features each option needs. The three options going into the PoC are A, B and C below. Two choices are still open inside C.

## Prerequisite knowledge

- **Policy order**: a policy is an ordered list of top-level items. Each item is a rule or a section, and a section holds its own ordered list of rules.
- **Option A**: one policy resource holds every rule and section, and their order is the order they are written in. There are no numbers.
- **Option B**: every rule is its own resource. Each section resource lists its own rules in order, and one top-level order resource lists the top-level rules and sections in order. There are no numbers.
- **Option C**: every rule and section is its own resource, and each one carries its own sparse position number (10, 20, 30…). There is no separate ordering resource.
- **Full ownership**: whatever resource orders a container must list *every* item in it, so an item it does not list is drift. This applies to A and B. A deletes such an item; B fails the plan naming it. C has no resource that sees a whole container.
- **Real API today**: rules and sections are created, updated and deleted one at a time. Order is changed by one atomic `PATCH /v1/policy/<type>/positions` carrying up to 100 moves. Create also accepts an optional placement directive (see the section READMEs). Deleting a section that still has rules is rejected (see the sweepers' "Rules go first" comment). Concurrent writes to the same policy are rejected (see the policypositions README).
- **Plan matching**: when Terraform renders a diff of a collection, it has to pair old elements with new ones. How it pairs them depends on the collection type, and that choice decides whether a one-line edit shows as one line or as half the policy changing.
- **Unknown at plan**: an id from a resource created in the same apply is `(known after apply)` during plan. A map key that is unknown makes the *whole* map unknown, so server ids can never be map keys.
- **Sparse positions**: position numbers with gaps between them, used only to sort, so an insert usually picks an unused number in a gap and nothing else changes.
- **Label**: in this document, a short name the user picks in HCL (for example `block_tor`). It is known at plan time, and the server never sees it.

## The mock model

Resource names follow `orderpoc_<type>_<option>`, for example `orderpoc_policy_a`, `orderpoc_rule_b` or `orderpoc_section_c`, so a name says which option it belongs to. Each option implements its own resource types, and nothing is shared between options. All of them talk to the same mock API.

| Option | Resources |
| --- | --- |
| A | `orderpoc_policy_a` |
| B | `orderpoc_rule_b`, `orderpoc_section_b`, `orderpoc_policy_order_b` (top-level order) |
| C | `orderpoc_rule_c`, `orderpoc_section_c` |
| All | function `provider::orderpoc::policy_order`, data source `orderpoc_live_order` |

Only enough fields to make the point:

| Object | Fields |
| --- | --- |
| rule | `id` (computed), `name`, `description`, `enabled` (default `true`), `action` (`allow` / `block`) |
| section | `id` (computed), `name`, `description` |

## The target policy used in every sketch

```
1. rule     allow_admins     allow
2. rule     block_tor        block
3. section  engineering
     3.1 rule  github        allow
     3.2 rule  ssh_bastion   allow
4. section  contractors
     4.1 rule  contractor_web allow
5. rule     default_deny     block
```

The edits each option is judged on:

| Edit | Example |
| --- | --- |
| Insert | add `block_pastebin` between `allow_admins` and `block_tor` |
| Reorder | swap `allow_admins` and `block_tor` |
| Move into section | move `block_tor` to the end of `engineering` |
| Edit content | change `ssh_bastion.action` to `block` |
| Delete section, keep its rules | remove `contractors` and make `contractor_web` a top-level rule |

## Measured facts that drive the comparison

I measured these, not assumed them. A throwaway provider (`/tmp/probe`, outside the repo) had one attribute of each collection type, and I ran `terraform plan` (Terraform 1.15.7, plugin framework 1.19.0) for an insert, a swap and a field edit.

| Schema type | Insert in the middle | Swap two elements | Edit one field |
| --- | --- | --- | --- |
| `ListNestedBlock` / `ListNestedAttribute` | **every later element shows as changed**, plus one `+` at the end | both elements show every field changed | clean, `~ action = "allow" -> "block"` |
| `ListAttribute` of strings | clean, one `+ "new"` line | one `- "a"` and one `+ "a"` line | n/a |
| `ListAttribute` of `ObjectType`, `DynamicAttribute` | clean, one `+ {...}` | one `- {...}` and one `+ {...}` | clean |
| `SetNestedBlock` / `SetNestedAttribute` | clean, one `+ {...}` | nothing to show, sets have no order | element shown as **removed and re-added** |
| `MapNestedAttribute` keyed by label | clean, `+ "new" = {...}` | nothing to show, maps have no order | clean, `~ "b" = { ~ action ... }` |

Four more findings:

1. **Nested list attributes do not get the clean list diff.** Terraform renders a minimal insert/delete diff only for plain list *attributes* of primitive or object type. `ListNestedAttribute` is matched by index exactly like a block. So "use an attribute instead of a block" does not fix ordered nested content.
2. **`ObjectType` element attributes are all required.** With `ListAttribute{ElementType: ObjectType{...}}`, leaving out a field is an error: `element 0: attribute "rules" is required`. The user would have to write `rules = null` on every rule. `DynamicAttribute` avoids that, but has no schema, so there is no validation, no defaults and no computed `id`.
3. **An unknown id in a list of ids is contained.** `order = [a, <new rule id>, b]` renders as `+ (known after apply)` for that one element. The rest of the list stays readable.
4. **Terraform destroys a removed resource before updating whatever referenced it.** I removed a resource and, in the same apply, dropped its id from another resource's list. The log showed `Destroying...` and then `Modifying...`. That order decides which options can delete a section and keep its rules in one apply (see "Problems that belong to an option").

## Baseline: today's `pb_policy_positions`

The real provider already ships a B-style design: independent `pb_<policy>_rule` and `pb_<policy>_section` resources, and one `pb_policy_positions` per policy. It is documented in the [policypositions README](../../../internal/provider/resources/policypositions/README.md) and the [set-vs-list decision](../../../wiki/decisions/use-a-set-for-rules-and-a-list-for-sections.md). Every candidate below is compared against it. Here is the target policy in today's syntax:

```hcl
resource "pb_policy_positions" "web" {
  policy_type = "security"

  rule {
    priority = 1
    id       = pb_security_rule.allow_admins.id
  }
  rule {
    priority = 2
    id       = pb_security_rule.block_tor.id
  }
  section {
    priority = 3
    id       = pb_security_section.engineering.id
    rule {
      priority = 4
      id       = pb_security_rule.github.id
    }
    rule {
      priority = 5
      id       = pb_security_rule.ssh_bastion.id
    }
  }
  section {
    priority = 6
    id       = pb_security_section.contractors.id
    rule {
      priority = 7
      id       = pb_security_rule.contractor_web.id
    }
  }
  rule {
    priority = 8
    id       = pb_security_rule.default_deny.id
  }
}
```

How it works:
- `rule` is a set block and `section` is a list block.
- `priority` counts 1..N with no gaps, across rules and sections together.
- A section's rules must carry the numbers *immediately after* the section's own number.
- It manages a **subset**: items it does not list are left alone and never show as drift. The candidates below use full ownership instead.

I reproduced this schema in the probe provider (set of `rule` blocks, list of `section` blocks, each section holding a set of `rule` blocks) and planned the same edits. These are the measured outputs.

**Insert** `block_pastebin` at 2. Every later item is renumbered, so one new rule touches the whole policy. Sets sort all their removals ahead of all their additions, so the old and new entry of the same rule do not even sit next to each other:

```
- rule {
    - id       = "0RL…DNY" -> null
    - priority = 8 -> null
  }
- rule {
    - id       = "0RL…TOR" -> null
    - priority = 2 -> null
  }
+ rule {
    + id       = "0RL…DNY"
    + priority = 9
  }
+ rule {
    + id       = "0RL…PST"
    + priority = 2
  }
+ rule {
    + id       = "0RL…TOR"
    + priority = 3
  }
~ section {
      id       = "0SR…ENG"
    ~ priority = 3 -> 4
    - rule { id = "0RL…GIT", priority = 4 }
    - rule { id = "0RL…SSH", priority = 5 }
    + rule { id = "0RL…GIT", priority = 5 }
    + rule { id = "0RL…SSH", priority = 6 }
  }
~ section {
      id       = "0SR…CON"
    ~ priority = 6 -> 7
    - rule { id = "0RL…CWB", priority = 7 }
    + rule { id = "0RL…CWB", priority = 8 }
  }
```

(The nested `rule` blocks are folded onto one line here for space. Terraform prints each as a full block.)

**Reorder** (swap `allow_admins` and `block_tor`): two removals followed by two additions, with opaque ids. Working out "these two swapped" means pairing ids by eye. **Move into section** (`block_tor` to the end of `engineering`): the consecutive-numbers rule forces `engineering` from 3 to 2 and both of its rules down by one, so a single move shows as six changed entries. **Edit content** is clean, on the rule resource. **Delete section, keep its rules** hits the destroy-before-update problem described under "Problems that belong to an option": today it needs two applies.

What today's design does well:
- It already exists and is tested against the real API.
- The subset model lets a policy be adopted gradually.
- Rules and sections are separate resources, so `for_each`, `lifecycle` and module splits all work.

What it does badly is the subject of this PoC:
- Every reorder edits hand-maintained numbers.
- One insert rewrites the plan of the whole policy.
- The plan shows only ids.


## Option A: one policy resource, order is file order

```hcl
resource "orderpoc_policy_a" "web" {
  name = "web-access"

  item {
    rule {
      name   = "allow_admins"
      action = "allow"
    }
  }
  item {
    rule {
      name   = "block_tor"
      action = "block"
    }
  }
  item {
    section {
      name = "engineering"
      rule {
        name   = "github"
        action = "allow"
      }
      rule {
        name   = "ssh_bastion"
        action = "allow"
      }
    }
  }
  # contractors section and default_deny follow the same pattern
}
```

The file reads top to bottom in evaluation order, which makes this the most intuitive option to write. The `item` wrapper is needed because HCL hands the provider each block type as its own collection. Without it, `rule` and `section` blocks written next to each other lose their relative order. A list attribute (`items = [{ rule = {...} }, { section = {...} }]`) is the same shape with different syntax, and it renders the same way (measured fact 1).

**Insert** (`block_pastebin` at position 2). Matching is by index, so every later item renders as rewritten. Each nested rule's `id` comes from matching by `name`, so the ids visibly shuffle too:

```
~ item {
    ~ rule {
        ~ id   = "0RL…TOR" -> (known after apply)
        ~ name = "block_tor" -> "block_pastebin"
          # (1 unchanged attribute hidden)
      }
  }
~ item {
    + rule {
        + action = "block"
        + id     = "0RL…TOR"
        + name   = "block_tor"
      }
    - section {
        - id   = "0SR…ENG" -> null
        - name = "engineering" -> null
        - rule { ... }
        - rule { ... }
      }
  }
# ...the same for engineering, contractors and default_deny, then one "+ item"
```

Reorder and move into a section render the same way: from the first changed index to the end, the diff is noise. Rule identity has to come from `name`, so renaming a rule deletes it and creates a new one with a new server id. The alternative is an extra `key` attribute on every rule.

The plan noise is a real disadvantage, but it does not disqualify the option. In return, A is the only option where order needs no upkeep of its own. Where a rule sits in the file is where it runs, nothing is written twice, and there is nothing separate to keep in sync.

## Option B: separate rules, each section orders its own rules, a top-level order resource

Rules carry content only:

```hcl
resource "orderpoc_rule_b" "github" {
  policy = "web-access"
  name   = "GitHub"
  action = "allow"
}

# ...or many at once:
resource "orderpoc_rule_b" "eng" {
  for_each = var.engineering_rules
  policy   = "web-access"
  name     = each.value.name
  action   = each.value.action
}
```

Each section is a resource that owns its content *and* the order of its rules. Rules are listed by label, and the label map ties each label to a rule id:

```hcl
resource "orderpoc_section_b" "engineering" {
  policy = "web-access"
  name   = "Engineering"

  rules = {
    github      = orderpoc_rule_b.github.id
    ssh_bastion = orderpoc_rule_b.ssh_bastion.id
  }
  order = ["github", "ssh_bastion"]
}
```

One resource per policy orders the top level, which mixes rules and sections:

```hcl
resource "orderpoc_policy_order_b" "web" {
  policy = "web-access"

  items = {
    allow_admins = orderpoc_rule_b.allow_admins.id
    block_tor    = orderpoc_rule_b.block_tor.id
    engineering  = orderpoc_section_b.engineering.id
    contractors  = orderpoc_section_b.contractors.id
    default_deny = orderpoc_rule_b.default_deny.id
  }
  order = ["allow_admins", "block_tor", "engineering", "contractors", "default_deny"]
}
```

The rules for a valid configuration:
- Labels are local to the resource they appear in.
- `order` must list every key of the map exactly once, and validation catches a typo at plan time, by name.
- Ids are map *values*, not keys, so a rule created in the same apply does not blank the map (measured).
- A rule listed in a section and also at the top level, or in two sections, can only be caught at apply, because it spans two resources. The mock rejects it with an error that names both.

**Insert** into the top level:

```
~ items = {
    + "block_pastebin" = (known after apply),
      # (5 unchanged elements hidden)
  }
~ order = [
      "allow_admins",
    + "block_pastebin",
      "block_tor",
      # (3 unchanged elements hidden)
  ]
```

**Reorder** shows `- "allow_admins"` and `+ "allow_admins"` inside `order`, and nothing else. **Move into section** (`block_tor` to the end of `engineering`) shows two resources changing, each by name. The top-level `items` and `order` each lose `"block_tor"`, and `orderpoc_section_b.engineering` gains it in `rules` and `order`. **Edit content** is a clean `~ action = "allow" -> "block"` on the rule resource.

Compared with a single positions resource for the whole policy (`B-keys`, discarded), the order of a section now sits next to the section. That makes the section the natural unit to hand to a team or a module, and a change to one section does not touch the top-level resource.

The cost: a rule's position lives apart from the rule, so adding a rule means editing two places, the rule and the list of the container it goes into. Each label is written twice (map and `order`). With a `for_each` rule set, the map collapses to `rules = { for k, r in orderpoc_rule_b.eng : k => r.id }`.

## Option C: separate rules and sections, each carries its own sparse position

There is no ordering resource. Every rule and section says where it goes:

```hcl
resource "orderpoc_section_c" "engineering" {
  policy   = "web-access"
  name     = "Engineering"
  position = 30
}

resource "orderpoc_rule_c" "allow_admins" {
  policy   = "web-access"
  name     = "Allow admins"
  action   = "allow"
  position = 10
}

resource "orderpoc_rule_c" "github" {
  policy     = "web-access"
  name       = "GitHub"
  action     = "allow"
  section_id = orderpoc_section_c.engineering.id
  position   = 10
}
```

This is the established pattern for independent ordered rules in the large cloud providers. `aws_network_acl_rule.rule_number`, `azurerm_network_security_rule.priority` and `google_compute_firewall.priority` are each a standalone resource carrying a sparse number, with no ordering resource. Those APIs store the number and sort by it on the server. That turns out to be the key question for C (see "Where the number lives" below).

**Insert** is one new resource, `+ position = 15`, and nothing else changes. **Reorder** is `~ position = 10 -> 25` on the moved rule, by resource address, so it reads by name. **Move into section** is `~ section_id = null -> "0SR…ENG"` and `~ position = 20 -> 30` on that one rule. **Edit content** is clean. Every edit touches exactly the resource being changed, and none of the plan noise from A or the two-places editing from B applies.

The cost is that no single place shows the order. To know what runs before what, you collect numbers from many resources, possibly across files and modules. That is the reason a separate way to print the final order is part of C (see "Seeing the final order").

### Open choices inside C

**Number scope.**
- **Per container (recommended).** Top-level rules and sections share one scale, and each section has its own scale for its rules. Moving a section moves its rules with it, and its rules' numbers never collide with anything outside it.
- **Global.** One scale for everything, like today's resource. It is brittle: a section's rules must fall between the section's number and the next top-level number, so growing a section can mean renumbering whatever comes after it, which breaks the hard requirement.

**Ties** (two items in one container with the same number). **Decided: layered.**
1. **Against items already in the policy:** the rule's plan step reads the live policy from the API and fails the plan on a tie. That includes items made in the UI.
2. **Between items in the same plan:** the `policy_order` function returns an error on a tie, which fails the plan. This only covers items the configuration passes to the function. With `for_each` rule sets that is one line, but it is a convention, not enforced.
3. **Anything left:** the server rejects it at apply and names the other item.

Considered and not chosen:
- **Reject at apply only** (Azure NSG priority).
- **Allow ties and resolve them by a fixed rule** (Google firewall priority, where deny beats allow). It is predictable, but a mistake goes unnoticed.

**Running out of gaps.** With whole numbers, inserting between 10 and 11 forces renumbering a neighbour. Two choices were considered:
- **Whole numbers with a convention** (steps of 10 or 100). **Decided.** It is simple and familiar from the cloud providers. Running out of a gap is accepted as a rare cost, and it touches only the neighbours, never the whole policy.
- **Decimal positions** (`position = 10.5`). There is always room between two numbers, but the numbers are less familiar and drift toward many decimal places in a hot spot.

**Where the number lives.** The real API numbers positions 1..N and does not store a sparse number. Two ways to deal with that:
- **API-native (recommended for the PoC): an API extension.** The server stores `position` on each rule and section and keeps the policy sorted by it. Each resource is then plain CRUD with one more field. Create puts the rule in its final spot at once, so a new rule never sits in the wrong place. Drift is simply "the number changed".
- **Emulated on today's API.** The provider would have to turn each rule's number into a move ("after the rule with the next lower number"). That needs every other item's number, and those numbers live only in other resources' state. Without somewhere server-side to keep them, this cannot be done reliably. The smallest API change that makes it possible is a client-writable field on each item, and at that point it is the native option with extra steps. The PoC records this as "C requires an API extension" rather than building the emulation.

### Seeing the final order

Three ways, and they answer different questions:

| Way | Shows | When |
| --- | --- | --- |
| Provider-defined function `provider::orderpoc::policy_order(...)` in an `output` | the **planned** order, computed from the configured numbers | in `terraform plan`, as a named diff |
| Data source `orderpoc_live_order` | the **live** order, read from the API | after apply, or in a plan that reads it |
| `pocctl list` CLI | the **live** order, outside Terraform | any time |

The plan-time output is measured. I used plain HCL in place of the function, sorting rules by position into an `output` list of names. Adding `block_pastebin` at 15 rendered as:

```
Changes to Outputs:
  ~ policy_order = [
        "allow_admins",
      + "block_pastebin",
        "block_tor",
        # (6 unchanged elements hidden)
    ]
```

The function only hides the sorting logic, which is ugly in raw HCL. It needs Terraform 1.8 or later. All three ways are useful to A and B too, but only C depends on them, because A and B already show the order in their own config.


## Problems that belong to an option, not to a shape

**Deleting a section and keeping its rules.** Terraform destroys a removed resource before it updates whatever referenced it (measured fact 4), and the API rejects deleting a section that still has rules.
- **A:** no problem. One resource orders its own calls, moving the rules out first.
- **B:** works in one apply. The section resource owns its rules' membership, so its `Delete` can legitimately move its rules to the top level before deleting itself. The top-level resource then puts them in place. For a moment they sit in a temporary spot.
- **C:** the section is destroyed while its rules still point at it. Either the API releases the children when a section is deleted (an extension), or the user needs two applies. The section's `Delete` cannot fix it, because membership belongs to the rules.

**Deleting a section together with its rules.**
- **A:** no problem.
- **B:** the section references its rules, so Terraform destroys the section first. Its `Delete` releases the rules, and then the rules are deleted.
- **C:** the rules reference the section, so Terraform deletes them first and the section last. This is the natural order.

**A new rule live in the wrong place.**
- **A:** none. A knows the final spot and uses the create placement directive the API already has.
- **B:** a new rule is created at the top and stays there until its section or the top-level resource moves it. If the apply fails in between, it stays there for good: for an allow rule above a deny, that is a security gap.
- **C (native):** none. The rule is created with its position.

**Concurrent writes.** The real API rejects concurrent writes to one policy.
- **A:** one resource, never affected.
- **B:** every section and the top-level resource write positions, so it needs `-parallelism=1` or provider retries.
- **C:** every rule write is a policy write, so it is the most exposed of the three, unless the extended API accepts concurrent writes.

**Items nobody declared** (made in the UI).
- **A:** authoritative: an undeclared item shows in the plan as a removal, and the apply deletes it. Declaring it adopts it. (Implementation found the plan-error version needed hidden bookkeeping; see `option-a.md`.)
- **B:** each container's resource sees its own container, so an unlisted item is a plan error that names it.
- **C:** nothing owns a container, so an item made in the UI just exists with its own number and Terraform never notices. C is a subset model by nature, like today's resource.

**Mistakes caught at plan time.**
- **A:** everything.
- **B:** everything inside one resource. A rule claimed by two containers is caught only at apply.
- **C:** each resource validates itself. A tie with a live item fails the plan through an API read, and a tie between configured items fails it through the order function. The server rejects anything that slips through.

## Discarded shapes

**`B-keys`: one positions resource for the whole policy, using labels.** Superseded by B, which keeps the labels but moves each section's order into the section resource.

**`B-ids`: positions as plain lists of ids.** It had the shortest HCL, but the plan shows only opaque ids (`- "0RL01J8QZ4K7ADM"`), and duplicates of a rule created in the same apply can only be caught at apply. Labels were chosen instead.

**`A-keys`: one policy resource, content in maps, order in lists of labels.** Once order lives in lists of labels, the rules' content no longer needs to sit inside one resource, so B offers the same configuration with separate rule resources. What is lost with it, control over the order of API calls, is kept by A.

**`B-blocks`: today's `pb_policy_positions` shape with full ownership.** One insert in the middle renumbers every item after it: in the baseline measurement, one new rule changed 13 entries in the plan. Not renumbering on insert is the hard requirement.

**`A-priority`: one policy resource with sparse numbers inside it.** It had the smallest diffs measured, but it combines the costs of A and C: one resource, and order read by sorting numbers. C keeps the sparse numbers and puts them on independent resources.

**C emulated on today's API.** See "Where the number lives" under C: without a server-side number, each resource cannot know where its neighbours sit.

## Scorecard

| | Today (`pb_policy_positions`) | A | B | C | D |
| --- | --- | --- | --- | --- | --- |
| Insert: config edits | new rule, plus renumber everything after it | one block in the right place | new rule, plus one label in two places | new rule with a free number | one line with a free number |
| Insert: plan | 13 entries, opaque ids | every later item rewritten | two named lines | one new resource | one new entry |
| Reorder: plan | `-`/`+` pairs, opaque ids | every item from the first change rewritten | one `-`/`+` pair of the label | one `~ position` | one `~ position` under the item's name |
| Move into section: plan | the section renumbered | rewritten from that index | two resources, by label | one rule: `section_id` and `position` | one entry out, one in |
| Order readable from config | by sorting numbers | yes, file order | yes, in `order` lists, one per container | no: needs the order function or the CLI | yes: the file must be written in position order, and the plan fails if it is not |
| Hand-maintained numbers | yes, gap-free | no | no | yes, sparse | yes, sparse |
| Separate thing to keep in sync | yes | no | yes | no | no |
| Mistakes caught at plan | priorities only | all | within each resource | per resource; ties at plan where possible, else at apply | within each container; a rule always has a place, since it exists only inside one |
| Rename keeps the server id | yes | no, unless an extra `key` attribute | yes | yes | no, the name is the identity |
| Split across teams or modules | yes | no | per section | per rule | per section |
| Unmanaged items | ignored (subset) | planned for deletion | plan error | ignored (subset) | planned for deletion, in each managed container |
| Delete section, keep rules | two applies | one apply | one apply | two applies, or API extension | one apply |
| New rule briefly in the wrong place | yes | no | yes | no (native) | no: created at its position |
| Concurrent policy writes | many resources | one resource | several resources | every rule | every container |
| Works on today's API unchanged | yes | yes | yes | **no** | **no** |

## Compared with today's solution

**Ease of configuration.** Today the author keeps a gap-free numbering scheme in their head. They write a number on every rule and section in a separate resource, keep a section's rules right after it, and renumber everything below an insert.
- **A:** order is file order. Inserting is writing a block in the right place, and moving into a section is cutting a block and pasting it inside the section.
- **B:** order is lists of labels, one per container. Inserting is one label in the right list, and moving into a section is moving a label between two resources. Each section's order sits next to the section.
- **C:** keeps numbers but makes them sparse, and puts them on the rule itself. An insert picks a free number, and nothing else is edited. Reading the order needs the order function or the CLI.

**Clearness of the plan.** Today one insert changed 13 entries, none named.
- **A:** carries names but shares today's cascade: one insert shows every later item as changed, because the list is matched by index.
- **B:** every edit is one or two named lines.
- **C:** every edit is one resource. With the order function as an output, the plan also shows the resulting order as a named diff.

**Ownership.**
- **Today and C** manage a subset: whatever the configuration does not mention is left alone. That is easy for adopting an existing policy, but changes made in the UI are invisible.
- **A and B** own every item in each container they manage. Nothing goes unnoticed, but import has to generate the full listing.

**Operational problems.** Today's design needs two applies to delete a section and keep its rules, places new rules at the top for a while, and runs into concurrent-write rejections.
- **A:** fixes all three.
- **B:** fixes the first, because the section owns its rules' membership. It keeps the other two.
- **C (native):** fixes the new-rule placement. It keeps the section-delete problem unless the API releases a deleted section's rules, and it is the most exposed to concurrent writes.

## API needs

| Capability | In the real API today | A | B | C | D |
| --- | --- | --- | --- | --- | --- |
| CRUD for a single rule or section | yes | yes | yes | yes | yes |
| Placement directive on create | yes | yes, a new rule never appears at the top | cannot use it: the rule has no placement | not needed, replaced by the stored position | not needed, replaced by the stored position |
| List the whole order | yes | yes | yes, also to detect unlisted items | for the data source and the CLI | yes, also to detect unlisted items |
| Atomic batch of moves (100 max) | yes | yes | yes, per section and for the top level | no | no |
| **Stored sparse position per item, policy sorted by it** | **no** | no | no | **required** | **required** |
| Reject ties | n/a | no | no | yes, as the backstop behind the plan-time checks | yes, as the backstop |
| Delete a non-empty section, releasing its rules | no | no | no, the section does it itself | yes, or two applies | no, the section does it itself |
| Atomic whole-policy replace | no | optional: removes half-applied failures | no | no | no |
| Concurrent writes to one policy | rejected | not affected | needs `-parallelism=1` or retries | needs the API to accept them, or retries | retries |

A and B work with today's API unchanged. C does not: it needs a new server-side field and new sorting behaviour, and that also changes the product. The UI's drag-and-drop has to assign a position too, for example the midpoint between the two neighbours.

## Requirements refined by this review

**Hard requirement:** inserting one item must never force renumbering, or rewriting the position of, any *other* item. This rules out today's gap-free numbering. C meets it as long as gaps last. With whole numbers (decided), running out of a gap forces renumbering a neighbour, which is accepted as rare and local. How the plan renders is *not* a hard requirement: a noisy plan is a disadvantage to weigh, which is why A stays.

**Also required:** a way to print the rules and sections in their final order, both planned and live.

Changes to the PoC plan:
1. The mock's core tier matches today's API: placement directive on create, rejects deleting a non-empty section, and rejects a write while another write to the same policy holds the lock (an error, not a wait).
2. The mock's extension tier adds what C needs: a stored `position` per item with the policy kept sorted by it, ties rejected, and optionally "delete section releases its rules".
3. Mock ids are opaque (`0RL…`/`0SR…` with random characters), so the readability of plans is judged honestly.
4. A keeps nested rule ids stable by matching on `name`. Names must be unique within a policy, and validation rejects duplicates at plan time.
5. B: labels are local to each resource. A rule claimed by two containers fails at apply, with an error that names both. A section's `Delete` releases its rules to the top level before deleting.
6. Order printing:
   - a provider-defined function `policy_order` for plan-time output;
   - a data source `orderpoc_live_order` for the live order;
   - `pocctl list` for the live order outside Terraform.
   All three work for every option.
7. Scenarios add "delete a section, keep its rules", "delete a section with its rules", "apply fails between rule create and its placement", "tie in C" and "insert with no gap left in C".

## Recommendation and open decisions

**Update after implementation: option B is disqualified.** It cannot guarantee at plan time that every rule and section has a place, because containers list their members and no single resource sees them all. A missing rule or section is only caught on the next plan, after the API has applied it. The full reasoning and the measurement are in `option-b.md`. Options A and C cannot express that mistake at all.


**Update: option D added.** D keeps everything inline in a container: `orderpoc_policy_d` holds a whole policy (rules and sections) and `orderpoc_section_d` one section, each listing what it holds with sparse positions and owning everything in it. The list is write-only, and the plan shows a computed `placements` map keyed by item name, because only a map plans one changed number as one line (measured against sets, lists and blocks in `option-d.md`). The file must be written in position order. It has no resource for a single rule, so a rule always has a place and the "listed nowhere" problem of B cannot happen. See `option-d.md`.

Implement **A**, **B** and **C (native, per-container whole numbers, layered tie handling)**:
- **A** keeps order inside the content and needs no upkeep.
- **B** keeps order in named lists next to each container.
- **C** puts a sparse number on each rule and needs an API change.

Together they cover the trade-off this PoC exists to explore.

Decided for C:
- **Whole-number positions**, with gaps by convention.
- **Layered tie handling:** a plan error against live items, a plan error via the order function, and server rejection as the backstop.

Not included: a read-only `effective_position` (the server's real 1..N) on C's resources. At plan time it would be stale for every rule except the one changed, and after each insert the next refresh would report every later rule as changed. The order function, the data source and `pocctl list` already cover what it would show. It can be added later without changing anything else.

Optionally, the mock provider can also implement today's shape as a reference resource, so the report shows today's plans next to the three options from the same scenario runs. The logic exists in `policypositions/moves.go` and can be reimplemented in the PoC.
