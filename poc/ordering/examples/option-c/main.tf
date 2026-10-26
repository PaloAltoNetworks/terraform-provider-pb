# Option C: every rule and section carries its own position, lowest first.
# Top-level rules and sections share one scale; each section's rules have
# their own. Leave gaps (10, 20, 30) so an insert never renumbers anything.
# To insert, pick a free number between two neighbours; to move, change the
# number (and section_id to move into or out of a section).

locals {
  policy = "web-access"
}

resource "orderpoc_rule_c" "allow_admins" {
  policy   = local.policy
  name     = "allow_admins"
  action   = "allow"
  position = 10
}

# Uncomment to insert a rule between allow_admins and block_tor.
# resource "orderpoc_rule_c" "block_pastebin" {
#   policy   = local.policy
#   name     = "block_pastebin"
#   action   = "block"
#   position = 15
# }

resource "orderpoc_rule_c" "block_tor" {
  policy   = local.policy
  name     = "block_tor"
  action   = "block"
  position = 20
}

#region engineering section
resource "orderpoc_section_c" "engineering" {
  policy   = local.policy
  name     = "engineering"
  position = 30
}

resource "orderpoc_rule_c" "github" {
  policy     = local.policy
  name       = "github"
  action     = "allow"
  section_id = orderpoc_section_c.engineering.id
  position   = 10
}

resource "orderpoc_rule_c" "ssh_bastion" {
  policy     = local.policy
  name       = "ssh_bastion"
  action     = "allow"
  section_id = orderpoc_section_c.engineering.id
  position   = 20
}
#endregion

resource "orderpoc_rule_c" "default_deny" {
  policy   = local.policy
  name     = "default_deny"
  action   = "block"
  position = 40
}
