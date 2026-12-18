# Changelog

## v0.1.1 (December 17, 2026)

ENHANCEMENTS:

* provider: requests that hit the API rate limit (HTTP 429), conflict (409), or a transient gateway error (HTTP 502, 503) are retried with backoff instead of failing the plan or apply. When the rate limit is reached, the provider pauses and resumes once the gateway lets requests through again, and it spreads requests out before the limit is reached.
## v0.1.0 (December 14, 2026)

NOTES:

* Initial release.
