resource "pb_user_group" "example" {
  name     = "contractors"
  user_ids = ["<user-id-1>", "<user-id-2>"]
}

# A group can be created with no members by leaving user_ids out, and removing
# every member later leaves an empty group.
# To rename a group, delete it and create a new one; name cannot change in place.
