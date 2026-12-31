// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package customapplication

// The wire types. Shapes come from cloud-apps' ogen types
// (apps/services/device-service/internal/controllers/mtlsopenapi/generated/
// oas_schemas_gen.go: CustomApplicationInput for the write side, the read
// schema for GET). Plain Go types with json tags for the wire and tfsdk tags
// for the schema; reflection matches tfsdk tags against the generated schema's
// attributes, so the tag set must match exactly in both directions.
//
// Pointers are the optional fields: the pointer keeps "not configured" distinct
// from "set to the zero value".

// Body is the POST payload. The PATCH payload is PatchBody.
//
// Two fields are outside the schema (tfsdk:"-"):
//   - Type is the oneOf discriminator the API requires in the body even though
//     the path already encodes it (/v1/applications/type/custom). It is not a
//     schema attribute; body.go hard-codes it to "custom".
//   - Urls is the wire shape for the url list. The API takes urls as an array of
//     {url, strict_mode} objects on write, but the schema exposes urls as a flat
//     list(string). So the url list is carried twice: UrlPatterns holds the
//     plan's strings (tfsdk:"urls", json:"-"), and body.go fills Urls from it
//     (json:"urls", tfsdk:"-"). See UrlInputBody below.
type Body struct {
	Type           string         `json:"type" tfsdk:"-"`
	Name           string         `json:"name" tfsdk:"name"`
	Description    *string        `json:"description,omitempty" tfsdk:"description"`
	Classification *string        `json:"classification,omitempty" tfsdk:"classification"`
	Category       *string        `json:"category" tfsdk:"category"`
	IconId         *string        `json:"iconId,omitempty" tfsdk:"icon_id"`
	UrlPatterns    []string       `json:"-" tfsdk:"urls"`
	Urls           []UrlInputBody `json:"urls,omitempty" tfsdk:"-"`
}

// PatchBody is the PATCH payload: Body without IconId, which the PATCH schema
// (CustomPatchApplicationInput) does not define. The icon is set on create only,
// and schema.go replaces the application when icon_id changes. The other fields
// are as in Body.
type PatchBody struct {
	Type           string         `json:"type" tfsdk:"-"`
	Name           string         `json:"name" tfsdk:"name"`
	Description    *string        `json:"description,omitempty" tfsdk:"description"`
	Classification *string        `json:"classification,omitempty" tfsdk:"classification"`
	Category       *string        `json:"category" tfsdk:"category"`
	UrlPatterns    []string       `json:"-" tfsdk:"urls"`
	Urls           []UrlInputBody `json:"urls,omitempty" tfsdk:"-"`
}

// UrlInputBody is the per-url write object, identical to prismabrowser_access_and_data_rule's.
// strict_mode is not in the schema: split_application_types.py flattens urls to
// a list of strings (the same way flatten_saas_urls.py does for access-and-data
// rules), and body.go sends strict_mode true for every url. strict_mode false is
// not supported.
//
// strict_mode true stops the server completing a partial url (with false,
// `example.com` would be stored as `*://example.com/*`). It also makes the
// server reject a url that is not normalized: surrounding whitespace, an
// uppercase scheme or host, a `www.` host or a query string (measured on
// staging, see README.md). A
// url already in that form reads back exactly as written.
//
// The tfsdk tags are kept to match the access-and-data definition. Reflection
// never reads them here, because Body.Urls is tfsdk:"-".
type UrlInputBody struct {
	URL        string `json:"url" tfsdk:"url"`
	StrictMode *bool  `json:"strict_mode,omitempty" tfsdk:"strict_mode"`
}

// Response is the GET body. urls comes back as a plain array of strings (the
// read shape), unlike the object array the write side takes — this is the one
// field whose read and write shapes differ, which is why Body and Response are
// separate structs rather than one shared type.
type Response struct {
	Id             string   `json:"id" tfsdk:"id"`
	Name           string   `json:"name" tfsdk:"name"`
	Description    *string  `json:"description" tfsdk:"description"`
	Classification *string  `json:"classification" tfsdk:"classification"`
	Category       *string  `json:"category" tfsdk:"category"`
	IconId         *string  `json:"iconId" tfsdk:"icon_id"`
	Urls           []string `json:"urls" tfsdk:"urls"`
}
