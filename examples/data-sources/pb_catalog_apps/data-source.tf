# The catalog holds tens of thousands of applications, so name is required. The
# server returns every application whose display name contains it, ignoring case,
# so "Slack" also finds "Slack Scheduler". Filter the result in HCL for an exact one.
data "pb_catalog_apps" "slack" {
  name = "Slack"
}

output "slack_ids" {
  value = [for app in data.pb_catalog_apps.slack.data : app.id if app.name == "Slack"]
}
