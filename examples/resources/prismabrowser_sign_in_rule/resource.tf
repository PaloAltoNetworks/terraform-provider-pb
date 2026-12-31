resource "prismabrowser_sign_in_rule" "example" {
  name   = "allow-corp-sign-in"
  mode   = "active"
  action = "allow"

  scope = {
    users = { is_any = true }
  }
}
