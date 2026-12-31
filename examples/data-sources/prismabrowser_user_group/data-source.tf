data "prismabrowser_user_group" "example" {
  id = "<id>"
}

# Or look the group up by name. The name must match exactly, including case, and
# belong to one group only: groups synced from SSO can share a name.
data "prismabrowser_user_group" "by_name" {
  name = "Engineering"
}

# The data source returns the group's id, name and user_ids, the ids of its members.
# Manage the group and its members with the prismabrowser_user_group resource.
