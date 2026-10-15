data "pb_user_group" "example" {
  id = "<id>"
}

# The data source returns the group's id, name and timestamps. It does not
# return members; manage those with the pb_user_group resource.
