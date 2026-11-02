# Option D, managing the whole policy. Each item of `items` is exactly one of:
#   rule    a rule at the top level of the policy
#   section a section, with its rules in `rules`
# Everything is written inline: the policy creates, updates and deletes it.
#
# Positions are lowest first and scoped to their container: the policy's items
# share one scale, each section's rules have their own. Leave gaps (10, 20, 30)
# so an insert never renumbers anything. Write the items in position order; the
# plan fails otherwise, naming the order to write them in. The positions exist
# only here: the API keeps the items in one list with consecutive positions, and
# the provider turns these into one reorder.
#
# `name` is Terraform's own key for an item. The API never sees it, and it is
# the item's identity: renaming it deletes the item and creates a new one.
# `description` is what the API and the UI show. It is required and need not be
# unique, and changing it updates the item in place.
#
# `items` is write-only: the plan shows `placements`, one entry per item keyed by
# its name, so changing one number is one line in the plan.
#
# The policy owns everything in it: a rule or section that no item mentions, for
# example one made in the UI, is deleted by the next apply.

locals {
  policy = "web-access"
}

resource "orderpoc_policy_d" "web" {
  policy = local.policy
  items = [
    { rule = { name = "allow_admins", description = "Allow admins", action = "allow", position = 10 } },
    # Uncomment to insert a rule between allow_admins and block_tor.
    # { rule = { name = "block_pastebin", description = "Block Pastebin", action = "block", position = 15 } },
    { rule = { name = "block_tor", description = "Block Tor", action = "block", position = 20 } },
    {
      section = {
        name        = "engineering"
        description = "Engineering"
        position    = 30
        rules = [
          { name = "github", description = "GitHub", action = "allow", position = 10 },
          { name = "ssh_bastion", description = "SSH bastion", action = "allow", position = 20 },
        ]
      }
    },
    { rule = { name = "default_deny", description = "Default deny", action = "block", position = 40 } },
  ]
}
