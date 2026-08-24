resource "pb_customization_rule" "example" {
  name = "no-incognito"
  mode = "active"

  scope = {
    users = { is_any = true }
  }

  controls = {
    incognito = { action = "block" }
  }
}
