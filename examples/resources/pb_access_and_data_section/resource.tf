resource "pb_access_and_data_section" "example" {
  name = "tier-1"

  # Placement is write-only: the API accepts it and never returns it.
  positioning = {
    target = { position = "top" }
  }
}
