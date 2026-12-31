// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package catalogapp

// Application is one catalog application as GET /v1/applications/type/catalog/{id}
// returns it. type and metadata are on the wire but not in the schema.
type Application struct {
	Id                string             `json:"id" tfsdk:"id"`
	Name              string             `json:"name" tfsdk:"name"`
	Description       *string            `json:"description" tfsdk:"description"`
	Type              string             `json:"type" tfsdk:"-"`
	Category          *string            `json:"category" tfsdk:"category"`
	Classification    *string            `json:"classification" tfsdk:"classification"`
	Tags              []Tag              `json:"tags" tfsdk:"tags"`
	Urls              []string           `json:"urls" tfsdk:"urls"`
	CatalogName       string             `json:"catalog_name" tfsdk:"catalog_name"`
	CatalogAttributes *CatalogAttributes `json:"catalog_attributes" tfsdk:"catalog_attributes"`
}

// CatalogAttributes are the vendor risk attributes of a catalog application.
// The API returns null for a value it has no data on, so every scalar is a pointer.
type CatalogAttributes struct {
	AllowsFineTuning              *bool    `json:"allows_fine_tuning" tfsdk:"allows_fine_tuning"`
	AuditLog                      *bool    `json:"audit_log" tfsdk:"audit_log"`
	C5                            *bool    `json:"c5" tfsdk:"c5"`
	Cjis                          *bool    `json:"cjis" tfsdk:"cjis"`
	Cobit                         *bool    `json:"cobit" tfsdk:"cobit"`
	ConsumptionModes              []string `json:"consumption_modes" tfsdk:"consumption_modes"`
	Coppa                         *bool    `json:"coppa" tfsdk:"coppa"`
	CopyrightIndemnity            *string  `json:"copyright_indemnity" tfsdk:"copyright_indemnity"`
	CsaStar                       *bool    `json:"csa_star" tfsdk:"csa_star"`
	DataOwnership                 *string  `json:"data_ownership" tfsdk:"data_ownership"`
	DataRetention                 *string  `json:"data_retention" tfsdk:"data_retention"`
	DataUsedInModels              *string  `json:"data_used_in_models" tfsdk:"data_used_in_models"`
	DisasterRecovery              *bool    `json:"disaster_recovery" tfsdk:"disaster_recovery"`
	EncryptionAtRest              *bool    `json:"encryption_at_rest" tfsdk:"encryption_at_rest"`
	EncryptionInTransit           *bool    `json:"encryption_in_transit" tfsdk:"encryption_in_transit"`
	EncryptionStrengthAtRest      *string  `json:"encryption_strength_at_rest" tfsdk:"encryption_strength_at_rest"`
	Fedramp                       *bool    `json:"fedramp" tfsdk:"fedramp"`
	Ferpa                         *bool    `json:"ferpa" tfsdk:"ferpa"`
	Ffiec                         *bool    `json:"ffiec" tfsdk:"ffiec"`
	FileContentSharing            *bool    `json:"file_content_sharing" tfsdk:"file_content_sharing"`
	Finra                         *bool    `json:"finra" tfsdk:"finra"`
	Fisma                         *bool    `json:"fisma" tfsdk:"fisma"`
	Gapp                          *bool    `json:"gapp" tfsdk:"gapp"`
	Gdpr                          *bool    `json:"gdpr" tfsdk:"gdpr"`
	GenaiTypes                    []string `json:"genai_types" tfsdk:"genai_types"`
	Glba                          *bool    `json:"glba" tfsdk:"glba"`
	HasMarketplace                *bool    `json:"has_marketplace" tfsdk:"has_marketplace"`
	Hipaa                         *bool    `json:"hipaa" tfsdk:"hipaa"`
	HitrustCsf                    *bool    `json:"hitrust_csf" tfsdk:"hitrust_csf"`
	HttpSecurityHeaders           *string  `json:"http_security_headers" tfsdk:"http_security_headers"`
	InputDataTypes                []string `json:"input_data_types" tfsdk:"input_data_types"`
	InputMonitoringAndReview      *string  `json:"input_monitoring_and_review" tfsdk:"input_monitoring_and_review"`
	IpBasedRestrictions           *bool    `json:"ip_based_restrictions" tfsdk:"ip_based_restrictions"`
	Isae3402                      *bool    `json:"isae_3402" tfsdk:"isae_3402"`
	Iso27001                      *bool    `json:"iso_27001" tfsdk:"iso_27001"`
	Iso27002                      *bool    `json:"iso_27002" tfsdk:"iso_27002"`
	Iso27017                      *bool    `json:"iso_27017" tfsdk:"iso_27017"`
	Iso27018                      *bool    `json:"iso_27018" tfsdk:"iso_27018"`
	Iso9000                       *bool    `json:"iso_9000" tfsdk:"iso_9000"`
	Iso9001                       *bool    `json:"iso_9001" tfsdk:"iso_9001"`
	Itar                          *bool    `json:"itar" tfsdk:"itar"`
	JerichoForumComm              *bool    `json:"jericho_forum_comm" tfsdk:"jericho_forum_comm"`
	Mfa                           *bool    `json:"mfa" tfsdk:"mfa"`
	NativeDataClassification      *bool    `json:"native_data_classification" tfsdk:"native_data_classification"`
	NistSp80053                   *bool    `json:"nist_sp_80053" tfsdk:"nist_sp_80053"`
	OutputDataTypes               []string `json:"output_data_types" tfsdk:"output_data_types"`
	PasswordPolicy                *bool    `json:"password_policy" tfsdk:"password_policy"`
	Pci                           *bool    `json:"pci" tfsdk:"pci"`
	PqcMethod                     []string `json:"pqc_method" tfsdk:"pqc_method"`
	PrivacyMarkJapan              *bool    `json:"privacy_mark_japan" tfsdk:"privacy_mark_japan"`
	PrivacyPolicy                 *bool    `json:"privacy_policy" tfsdk:"privacy_policy"`
	PrivacyShield                 *bool    `json:"privacy_shield" tfsdk:"privacy_shield"`
	ProtectedFromDowngradeAttacks *bool    `json:"protected_from_downgrade_attacks" tfsdk:"protected_from_downgrade_attacks"`
	QuantumReadiness              *bool    `json:"quantum_readiness" tfsdk:"quantum_readiness"`
	Rbac                          *bool    `json:"rbac" tfsdk:"rbac"`
	SafeHarbor                    *bool    `json:"safe_harbor" tfsdk:"safe_harbor"`
	Saml                          *bool    `json:"saml" tfsdk:"saml"`
	SecurityGuardrails            []string `json:"security_guardrails" tfsdk:"security_guardrails"`
	SessionTimeout                *string  `json:"session_timeout" tfsdk:"session_timeout"`
	Soc1                          *bool    `json:"soc1" tfsdk:"soc1"`
	Soc2                          *bool    `json:"soc2" tfsdk:"soc2"`
	Sox                           *bool    `json:"sox" tfsdk:"sox"`
	SpoofRiskLevel                *string  `json:"spoof_risk_level" tfsdk:"spoof_risk_level"`
	Ssae18                        *bool    `json:"ssae18" tfsdk:"ssae18"`
	TermsAndConditions            *bool    `json:"terms_and_conditions" tfsdk:"terms_and_conditions"`
	ThirdPartyDataSharing         *bool    `json:"third_party_data_sharing" tfsdk:"third_party_data_sharing"`
	Trustarc                      *bool    `json:"trustarc" tfsdk:"trustarc"`
}

type Tag struct {
	Id   string `json:"id" tfsdk:"id"`
	Name string `json:"name" tfsdk:"name"`
}

// page is one response of the listing endpoint, used to find an application by name.
type page struct {
	Data     []Application `json:"data"`
	PageInfo struct {
		HasNextPage bool   `json:"hasNextPage"`
		Cursor      string `json:"cursor"`
	} `json:"pageInfo"`
}
