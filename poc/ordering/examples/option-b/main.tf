# Option B: every rule is its own resource. Order lives in two places:
#   - each orderpoc_section_b lists its rules, by label, in `order`;
#   - orderpoc_policy_order_b lists the top-level rules and sections.
# To insert, remove or move an item, edit the right `order` list (and the map
# above it), then run terraform plan.

locals {
  policy = "web-access"
}

resource "orderpoc_rule_b" "allow_admins" {
  policy = local.policy
  name   = "allow_admins"
  action = "allow"
}

# Uncomment, and its two lines in orderpoc_policy_order_b.web, to insert a rule
# between allow_admins and block_tor.
# resource "orderpoc_rule_b" "block_pastebin" {
#   policy = local.policy
#   name   = "block_pastebin"
#   action = "block"
# }

resource "orderpoc_rule_b" "block_tor" {
  policy = local.policy
  name   = "block_tor"
  action = "block"
}

resource "orderpoc_rule_b" "github" {
  policy = local.policy
  name   = "github"
  action = "allow"
}

resource "orderpoc_rule_b" "ssh_bastion" {
  policy = local.policy
  name   = "ssh_bastion"
  action = "allow"
}

resource "orderpoc_rule_b" "default_deny" {
  policy = local.policy
  name   = "default_deny"
  action = "block"
}

resource "orderpoc_section_b" "engineering" {
  policy = local.policy
  name   = "engineering"

  rules = {
    github      = orderpoc_rule_b.github.id
    ssh_bastion = orderpoc_rule_b.ssh_bastion.id
  }
  order = ["github", "ssh_bastion"]
}

resource "orderpoc_policy_order_b" "web" {
  policy = local.policy

  items = {
    allow_admins = orderpoc_rule_b.allow_admins.id
    # block_pastebin = orderpoc_rule_b.block_pastebin.id
    block_tor    = orderpoc_rule_b.block_tor.id
    engineering  = orderpoc_section_b.engineering.id
    default_deny = orderpoc_rule_b.default_deny.id
  }
  order = [
    "allow_admins",
    # "block_pastebin",
    "block_tor",
    "engineering",
    "default_deny",
  ]
}
