data "pb_user_group" "example" {
  id = "<id>"
}

# The data source returns the group's id, name and user_ids, the ids of its members.
# Manage the group and its members with the pb_user_group resource.
