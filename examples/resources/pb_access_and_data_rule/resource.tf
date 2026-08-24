resource "pb_access_and_data_rule" "example" {
  name = "allow-saas-with-logging"
  mode = "active"

  scope = {
    users         = { is_any = true }
    device_groups = { is_any = true }
  }

  access = { action = "allow" }

  # applications carries minProperties: 1, so at least one category must be set.
  applications = {
    saas = { access_mode = "any" }
  }

  data_controls = {
    camera = { action = "block" }

    clipboard = {
      data_in  = { action = "allow", active = true }
      data_out = { action = "block", active = true }
    }
  }

  # should_log_query_params is only accepted when log_level is "on", and
  # evidence_type only when it is "enhanced".
  tracking = {
    log_level                        = "on"
    session_recording                = true
    should_log_query_params          = true
    should_log_spa_navigation_events = true
  }
}
