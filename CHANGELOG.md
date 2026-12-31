# Changelog

## v0.2.0 (December 31, 2026)

BREAKING CHANGES:

* pb_access_and_data_rule, pb_security_rule, pb_customization_rule: `description = ""` is rejected at plan. The API returns "" for an unset description too, so it never applied as written. Remove the line instead.
* pb_access_and_data_rule: `access.webpage_frame.text = ""` is rejected at plan, and so are `auto_redirect_to_prisma_browser` and `custom_dialog_text` alongside `access.open_in_prisma_browser.redirect_to_prisma_browser = false`. The API accepts these and does not store them. Remove them instead.

FEATURES:

* New data source pb_user: look a user up by id or email, and read its name, status, devices and user groups.

ENHANCEMENTS:

* pb_access_and_data_rule, pb_security_rule, pb_customization_rule: a refresh makes only the GET request. It no longer sends a dry run when state differs from the GET.
* pb_access_and_data_rule: `terraform import` recovers the values the API leaves out of its response when false or inactive (`access.mfa_required`, the login booleans, `tracking.should_log_query_params` and an inactive clipboard direction), so an imported rule plans no update for them.
* pb_user_group, pb_device_group data sources: look a group up by name as well as by id. The name must match exactly, and a name shared by several groups is an error that lists their ids.
* pb_publish_draft: new `only_my_changes` option publishes only the pending changes last updated by the provider's service account and leaves everyone else's in the draft.

BUG FIXES:

* pb_access_and_data_rule: `login_controls.form_login.mfa_required`, `account_protection` and `shared_account_protection`, `passkey_login.mfa_required` and `social_login.mfa_required` are now Optional and Computed. The API leaves a `false` out of its responses, so an unset one now reads `false`, as the server stores it, instead of null.
## v0.1.1 (December 17, 2026)

ENHANCEMENTS:

* provider: requests that hit the API rate limit (HTTP 429), conflict (409), or a transient gateway error (HTTP 502, 503) are retried with backoff instead of failing the plan or apply. When the rate limit is reached, the provider pauses and resumes once the gateway lets requests through again, and it spreads requests out before the limit is reached.
## v0.1.0 (December 14, 2026)

NOTES:

* Initial release.
