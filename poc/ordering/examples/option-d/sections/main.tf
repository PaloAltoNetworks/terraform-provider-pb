# Option D, managing specific sections only. There is no orderpoc_policy_d:
# top-level rules, other sections, and where these sections sit at the top
# level are left alone. A new section is created at the bottom of the policy.
#
# Each section owns everything in it: a rule in it that its list does not
# mention, for example one made in the UI, is deleted by the next apply. Every
# orderpoc_rule_d belongs in a section; one that no section lists stays at the
# bottom of the policy, outside any section, and the plan warns about it.

locals {
  policy = "web-access"
}

#region engineering section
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

resource "orderpoc_section_d" "engineering" {
  policy = local.policy
  name   = "engineering"
  items = [
    { id = orderpoc_rule_d.github, position = 10 },
    { id = orderpoc_rule_d.ssh_bastion, position = 20 },
  ]
}
#endregion

#region finance section
resource "orderpoc_rule_d" "payroll" {
  policy = local.policy
  name   = "payroll"
  action = "allow"
}

resource "orderpoc_section_d" "finance" {
  policy = local.policy
  name   = "finance"
  items = [
    { id = orderpoc_rule_d.payroll, position = 10 },
  ]
}
#endregion
