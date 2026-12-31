data "prismabrowser_device_group" "example" {
  id = "<id>"
}

# Or look the group up by name. The name must match exactly, including case.
data "prismabrowser_device_group" "by_name" {
  name = "Corporate laptops"
}

# The data source returns the group as the API stores it, including devices: the
# ids of devices whose browsers report a match. Disabled checks are absent, and a
# check that is not enabled reads as null, such as attributes.screen_lock.
