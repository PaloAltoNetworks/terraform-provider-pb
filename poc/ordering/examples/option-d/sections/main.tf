# Option D, managing specific sections only. There is no orderpoc_policy_d:
# top-level rules, other sections, and where these sections sit at the top
# level are left alone. A new section is created at the bottom of the policy.
#
# Each section lists its rules in `rules`, written inline: the section creates,
# updates and deletes them, in position order. It owns everything in it: a rule
# in it that `rules` does not mention, for example one made in the UI, is
# deleted by the next apply.

locals {
  policy = "web-access"
}

resource "orderpoc_section_d" "engineering" {
  policy = local.policy
  name   = "engineering"
  rules = [
    { name = "github", action = "allow", position = 10 },
    { name = "ssh_bastion", action = "allow", position = 20 },
  ]
}

resource "orderpoc_section_d" "finance" {
  policy = local.policy
  name   = "finance"
  rules = [
    { name = "payroll", action = "allow", position = 10 },
  ]
}
