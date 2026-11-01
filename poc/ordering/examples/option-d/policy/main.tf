# Option D, managing the whole policy. Each item of `items` is exactly one of:
#   rule    a rule at the top level of the policy
#   section a section, with its rules in `rules`
# Everything is written inline: the policy creates, updates and deletes it.
#
# Positions are lowest first and scoped to their container: the policy's items
# share one scale, each section's rules have their own. Leave gaps (10, 20, 30)
# so an insert never renumbers anything. Write the items in position order; the
# plan fails otherwise, naming the order to write them in.
#
# `items` is write-only: the plan shows `placements`, one entry per item keyed by
# its name, so changing one number is one line in the plan. An item is
# identified by its name: renaming it deletes it and creates a new one.
#
# The policy owns everything in it: a rule or section that no item mentions, for
# example one made in the UI, is deleted by the next apply.

locals {
  policy = "web-access"
}

resource "orderpoc_policy_d" "web" {
  policy = local.policy
  items = [
    { rule = { name = "allow_admins", action = "allow", position = 10 } },
    # Uncomment to insert a rule between allow_admins and block_tor.
    # { rule = { name = "block_pastebin", action = "block", position = 15 } },
    { rule = { name = "block_tor", action = "block", position = 20 } },
    {
      section = {
        name     = "engineering"
        position = 30
        rules = [
          { name = "github", action = "allow", position = 10 },
          { name = "ssh_bastion", action = "allow", position = 20 },
        ]
      }
    },
    { rule = { name = "default_deny", action = "block", position = 40 } },
  ]
}
