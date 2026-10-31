# Option D, managing the whole policy. Rules carry no position: the section
# or policy that lists a rule gives it one. Positions are lowest first and
# scoped to their container: the policy's items share one scale, each
# section's rules have their own. Leave gaps (10, 20, 30) so an insert never
# renumbers anything. The positions set the order, so items can be written in
# any order; keeping them in position order makes the file read like the policy.
# `items` is write-only: the plan shows `placements`, one entry per item keyed
# by its name, so changing one number is one line in the plan.
#
# The policy owns everything in it: a rule or section in the policy that no
# list mentions, for example one made in the UI, is deleted by the next apply.

locals {
  policy = "web-access"
}

resource "orderpoc_rule_d" "allow_admins" {
  policy = local.policy
  name   = "allow_admins"
  action = "allow"
}

resource "orderpoc_rule_d" "block_tor" {
  policy = local.policy
  name   = "block_tor"
  action = "block"
}

# Uncomment to insert a rule between allow_admins and block_tor, together with
# its line in orderpoc_policy_d.web below.
# resource "orderpoc_rule_d" "block_pastebin" {
#   policy = local.policy
#   name   = "block_pastebin"
#   action = "block"
# }

resource "orderpoc_rule_d" "github" {
  policy = local.policy
  name   = "github"
  action = "allow"
}

resource "orderpoc_rule_d" "ssh_bastion" {
  policy = local.policy
  name   = "ssh_bastion"
  action = "allow"
}

resource "orderpoc_rule_d" "default_deny" {
  policy = local.policy
  name   = "default_deny"
  action = "block"
}

resource "orderpoc_section_d" "engineering" {
  policy = local.policy
  name   = "engineering"
  items = [
    { id = orderpoc_rule_d.github, position = 10 },
    { id = orderpoc_rule_d.ssh_bastion, position = 20 },
  ]
}

resource "orderpoc_policy_d" "web" {
  policy = local.policy
  items = [
    { id = orderpoc_rule_d.allow_admins, position = 10 },
    # { id = orderpoc_rule_d.block_pastebin, position = 15 },
    { id = orderpoc_rule_d.block_tor, position = 20 },
    { id = orderpoc_section_d.engineering, position = 30 },
    { id = orderpoc_rule_d.default_deny, position = 40 },
  ]
}
