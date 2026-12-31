resource "prismabrowser_user_group" "example" {
  name     = "contractors"
  user_ids = ["<user-id-1>", "<user-id-2>"]
}

# A group can be created with no members by leaving user_ids out, and removing
# every member later leaves an empty group.
# Renaming a group updates it in place and keeps its id.
