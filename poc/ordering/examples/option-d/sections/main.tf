# Option D, managing specific sections only. There is no orderpoc_policy_d:
# top-level rules, other sections, and where these sections sit at the top
# level are left alone. A new section is created at the bottom of the policy.
#
# A section is identified by its resource address and the id Terraform keeps for
# it; its `description` is what the API and the UI show.
#
# Each section lists its rules in `rules`, written inline: the section creates,
# updates and deletes them, in position order. A rule's `name` is Terraform's own
# key for it and is never sent to the API; its `description` is what the API
# shows. A section owns everything in it: a rule in it that `rules` does not
# mention, for example one made in the UI, is deleted by the next apply.

locals {
  policy = "web-access"
}

resource "orderpoc_section_d" "engineering" {
  policy      = local.policy
  description = "Engineering"
  rules = [
    { name = "github", description = "GitHub", action = "allow", position = 10 },
    { name = "ssh_bastion", description = "SSH bastion", action = "allow", position = 20 },
  ]
}

resource "orderpoc_section_d" "finance" {
  policy      = local.policy
  description = "Finance"
  rules = [
    { name = "payroll", description = "Payroll", action = "allow", position = 10 },
  ]
}
