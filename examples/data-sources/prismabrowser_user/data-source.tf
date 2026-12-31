data "prismabrowser_user" "example" {
  email = "jane.doe@example.com"
}

# Or look the user up by id.
data "prismabrowser_user" "by_id" {
  id = "<id>"
}

# The email must match exactly, including case, and belong to one user only:
# users from different identity providers can share an email. Deleted users are
# only found by id.
output "jane_groups" {
  value = [for g in data.prismabrowser_user.example.user_groups : g.name]
}
