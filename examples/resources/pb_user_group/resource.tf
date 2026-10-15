resource "pb_user_group" "example" {
  name     = "contractors"
  user_ids = ["<user-id-1>", "<user-id-2>"]
}

# A group can be created with no members by leaving user_ids out. Once it has
# members it cannot be emptied again: the API refuses to remove the last one.
# To rename a group, delete it and create a new one; name cannot change in place.
