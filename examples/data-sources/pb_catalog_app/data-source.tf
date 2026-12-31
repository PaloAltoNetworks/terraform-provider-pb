# Find a catalog application by its display name, matched exactly and ignoring
# case, and use its id in a rule. Set either name or id, not both.
data "pb_catalog_app" "slack" {
  name = "Slack"
}

resource "pb_access_and_data_rule" "example" {
  name = "allow-slack"
  mode = "active"

  applications = {
    saas = {
      access_mode = "specific"
      specific    = { application_ids = [data.pb_catalog_app.slack.id] }
    }
    private            = { access_mode = "none" }
    non_web            = { access_mode = "none" }
    local_desktop      = { access_mode = "none" }
    application_groups = { access_mode = "none" }
  }

  access   = { action = "allow" }
  tracking = { log_level = "on" }

  data_controls = {
    camera = { action = "block" }
  }
}

# catalog_attributes carries the vendor's risk data, for example
# data.pb_catalog_app.slack.catalog_attributes.soc2. catalog_name is the
# catalog's lowercase slug, such as "slack".
