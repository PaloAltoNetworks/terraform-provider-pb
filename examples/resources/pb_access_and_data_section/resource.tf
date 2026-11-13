# Needs the provider set to manage sections one by one, and Terraform 1.11 or later.
provider "pb" {
  policy_management = { access_and_data = "sections" }
}

# The section owns its rules. They are created and put in the order of their positions in the same
# apply, and a rule the section holds that is not listed here is deleted. Leave gaps between positions
# (10, 20, 30) so that adding a rule renumbers nothing.
resource "pb_access_and_data_section" "contractors" {
  name = "Contractors"

  rules = [
    { // Contractors: GitHub
      tf_name  = "github"
      position = 10
      name     = "Contractors: GitHub"
      mode     = "active"

      applications = {
        saas = {
          access_mode = "specific"
          specific    = { urls = ["*://github.com/*"] }
        }
        private            = { access_mode = "none" }
        non_web            = { access_mode = "none" }
        local_desktop      = { access_mode = "none" }
        application_groups = { access_mode = "none" }
      }

      access   = { action = "allow" }
      tracking = { log_level = "on" }
    },
    { // Contractors: everything else
      tf_name  = "everything_else"
      position = 20
      name     = "Contractors: everything else"
      mode     = "active"

      applications = {
        saas = {
          access_mode = "specific"
          specific    = { urls = ["*://*/*"] }
        }
        private            = { access_mode = "none" }
        non_web            = { access_mode = "none" }
        local_desktop      = { access_mode = "none" }
        application_groups = { access_mode = "none" }
      }

      access   = { action = "block" }
      tracking = { log_level = "on" }
    },
  ]
}

# A plan shows `placements`, one entry per rule keyed by its tf_name, and not the rules themselves.
# Changing one position is one line under that tf_name. A new section is created at the bottom of the
# policy, above the default rule, so its rules never outrank the ones already there.
