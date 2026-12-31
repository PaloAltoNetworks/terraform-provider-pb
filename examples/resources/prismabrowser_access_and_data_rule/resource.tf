resource "prismabrowser_access_and_data_rule" "example" {
  name = "restrict-saas-downloads"
  mode = "active"

  applications = {
    saas = {
      access_mode = "specific"
      # URLs are stored exactly as written: no protocol or path wildcards are
      # added for you.
      specific = { urls = ["*://drive.example.com/*"] }
    }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }

  access = {
    action       = "allow"
    mfa_required = true
  }

  data_controls = {
    camera = { action = "block" }

    file_protection = {
      file_download = {
        action           = "block"
        file_type_filter = { operator = "in", predefined_types = ["archives"] }
        file_size_limit  = { operator = "greaterThan", value = 10, unit = "MB" }
      }
    }
  }

  tracking = {
    log_level = "on"
  }
}

# A rule is created at the top of the policy. Use prismabrowser_policy_positions to place
# it, and to move it into a section.
