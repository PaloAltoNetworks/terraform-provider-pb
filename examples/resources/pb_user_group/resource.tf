resource "pb_user_group" "example" {
  name     = "Engineering Team"
  user_ids = ["user-001", "user-002"]
}
