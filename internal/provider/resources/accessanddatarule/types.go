// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"github.com/PaloAltoNetworks/terraform-provider-prisma-browser/internal/provider/shared"
)

// The wire types. Shapes come from cloud-apps' ogen types
// (apps/services/device-service/internal/controllers/mtlsopenapi/generated/
// oas_schemas_gen.go); the field set comes from apispec.yml, which is
// production's contract and a strict subset of what cloud-apps serves.
//
// Plain Go types only. A framework type here marshals as its internal struct
// and the API answers `decode field "name": unexpected byte 123 '{'`.
// body_test.go asserts the produced JSON.
//
// Pointers are the optional fields: the pointer distinguishes "not configured"
// from "set to the zero value".
//
// Two tags per field. json is the API's name, tfsdk is the schema's: the
// framework reflects a struct into an object value by matching tfsdk tags
// against the attribute names, so a subtree whose field set matches its
// schema block converts with one types.ObjectValueFrom call and no hand
// mapping. The match must be exact in both directions — a field with no
// attribute, or an attribute with no field, is a conversion error.

// Body is the POST/PUT payload. Both endpoints take the same shape.
type Body struct {
	Name                string            `json:"name" tfsdk:"name"`
	Mode                string            `json:"mode" tfsdk:"mode"`
	Description         *string           `json:"description,omitempty" tfsdk:"description"`
	AuthenticationState *string           `json:"authenticationState,omitempty" tfsdk:"authentication_state"`
	Scope               *shared.ScopeBody `json:"scope,omitempty" tfsdk:"scope"`
	Applications        ApplicationsBody  `json:"applications" tfsdk:"applications"`
	Access              Access            `json:"access" tfsdk:"access"`
	DataControls        *DataControls     `json:"dataControls,omitempty" tfsdk:"data_controls"`
	LoginControls       *LoginControls    `json:"loginControls,omitempty" tfsdk:"login_controls"`
	Tracking            Tracking          `json:"tracking" tfsdk:"tracking"`
	Dlp                 *Dlp              `json:"dlp,omitempty" tfsdk:"dlp"`
}

// Response is the GET body. Almost everything is a pointer because the by-id
// read marks all of it optional.
type Response struct {
	Id                  string             `json:"id" tfsdk:"id"`
	Name                string             `json:"name" tfsdk:"name"`
	Mode                string             `json:"mode" tfsdk:"mode"`
	Priority            int64              `json:"priority" tfsdk:"priority"`
	Description         *string            `json:"description" tfsdk:"description"`
	AuthenticationState *string            `json:"authenticationState" tfsdk:"authentication_state"`
	Scope               shared.ScopeAPI    `json:"scope" tfsdk:"scope"`
	Section             *shared.SectionRef `json:"section" tfsdk:"section"`
	Applications        *ApplicationsAPI   `json:"applications" tfsdk:"applications"`
	Access              *Access            `json:"access" tfsdk:"access"`
	DataControls        *DataControls      `json:"dataControls" tfsdk:"data_controls"`
	LoginControls       *LoginControls     `json:"loginControls" tfsdk:"login_controls"`
	Tracking            *Tracking          `json:"tracking" tfsdk:"tracking"`
	Dlp                 *Dlp               `json:"dlp" tfsdk:"dlp"`
}

// applications is the one subtree whose read shape differs from its write
// shape: ids come back read-expanded as {id,name} objects (shared.EntityRefs
// collapses both forms) and saas urls come back as plain strings. access,
// dataControls, loginControls and tracking round-trip unchanged, so one type
// each serves both directions.

type ApplicationsBody struct {
	Saas              *SaasBody              `json:"saas,omitempty" tfsdk:"saas"`
	Private           *PrivateBody           `json:"private,omitempty" tfsdk:"private"`
	NonWeb            *NonWebBody            `json:"nonWeb,omitempty" tfsdk:"non_web"`
	LocalDesktop      *LocalDesktopBody      `json:"localDesktop,omitempty" tfsdk:"local_desktop"`
	ApplicationGroups *ApplicationGroupsBody `json:"applicationGroups,omitempty" tfsdk:"application_groups"`
	TenantConditions  *TenantConditionsBody  `json:"tenantConditions,omitempty" tfsdk:"tenant_conditions"`
}

type SaasBody struct {
	AccessMode string            `json:"accessMode" tfsdk:"access_mode"`
	Specific   *SaasSpecificBody `json:"specific,omitempty" tfsdk:"specific"`
}

// urls is the one field whose schema shape differs from the wire shape, so it
// is carried twice: UrlPatterns is what the plan holds and Urls is what the API
// takes. urlsToBody fills the second from the first.
type SaasSpecificBody struct {
	ApplicationIds     []string       `json:"applicationIds,omitempty" tfsdk:"application_ids"`
	UrlPatterns        []string       `json:"-" tfsdk:"urls"`
	Urls               []UrlInputBody `json:"urls,omitempty" tfsdk:"-"`
	WebClassifications []string       `json:"webClassifications,omitempty" tfsdk:"web_classifications"`
}

type UrlInputBody struct {
	URL        string `json:"url" tfsdk:"url"`
	StrictMode *bool  `json:"strict_mode,omitempty" tfsdk:"strict_mode"`
}

type PrivateBody struct {
	AccessMode string               `json:"accessMode" tfsdk:"access_mode"`
	Specific   *PrivateSpecificBody `json:"specific,omitempty" tfsdk:"specific"`
}

type PrivateSpecificBody struct {
	ApplicationIds []string `json:"applicationIds,omitempty" tfsdk:"application_ids"`
}

type NonWebBody struct {
	AccessMode            string              `json:"accessMode" tfsdk:"access_mode"`
	AllowManualConnection *bool               `json:"allowManualConnection,omitempty" tfsdk:"allow_manual_connection"`
	Specific              *NonWebSpecificBody `json:"specific,omitempty" tfsdk:"specific"`
}

type NonWebSpecificBody struct {
	ApplicationIds []string `json:"applicationIds,omitempty" tfsdk:"application_ids"`
}

type LocalDesktopBody struct {
	AccessMode string                    `json:"accessMode" tfsdk:"access_mode"`
	Specific   *LocalDesktopSpecificBody `json:"specific,omitempty" tfsdk:"specific"`
}

type LocalDesktopSpecificBody struct {
	ApplicationIds []string `json:"applicationIds,omitempty" tfsdk:"application_ids"`
}

type ApplicationGroupsBody struct {
	AccessMode string                         `json:"accessMode" tfsdk:"access_mode"`
	Specific   *ApplicationGroupsSpecificBody `json:"specific,omitempty" tfsdk:"specific"`
}

type ApplicationGroupsSpecificBody struct {
	ApplicationGroupIds []string `json:"applicationGroupIds,omitempty" tfsdk:"application_group_ids"`
}

type TenantConditionsBody struct {
	Google             *GoogleTenantConditionBody             `json:"google,omitempty" tfsdk:"google"`
	GoogleCloudConsole *GoogleCloudConsoleTenantConditionBody `json:"googleCloudConsole,omitempty" tfsdk:"google_cloud_console"`
	AWS                *AwsTenantConditionBody                `json:"aws,omitempty" tfsdk:"aws"`
	Microsoft365       *Microsoft365TenantConditionBody       `json:"microsoft365,omitempty" tfsdk:"microsoft365"`
	Slack              *SlackTenantConditionBody              `json:"slack,omitempty" tfsdk:"slack"`
	Openai             *OpenAITenantConditionBody             `json:"openai,omitempty" tfsdk:"openai"`
	Github             *GitHubTenantConditionBody             `json:"github,omitempty" tfsdk:"github"`
	Claudeai           *ClaudeAITenantConditionBody           `json:"claudeai,omitempty" tfsdk:"claudeai"`
	Apps               map[string]AppTenantCondition          `json:"apps,omitempty" tfsdk:"apps"`
}

type GoogleTenantConditionBody struct {
	Domains []string `json:"domains,omitempty" tfsdk:"domains"`
}

type GoogleCloudConsoleTenantConditionBody struct {
	Domains []string `json:"domains,omitempty" tfsdk:"domains"`
}

type AwsTenantConditionBody struct {
	AccountIds []string `json:"accountIds,omitempty" tfsdk:"account_ids"`
	Regions    []string `json:"regions,omitempty" tfsdk:"regions"`
}

type Microsoft365TenantConditionBody struct {
	Domains       []string `json:"domains,omitempty" tfsdk:"domains"`
	ResourceHosts []string `json:"resourceHosts,omitempty" tfsdk:"resource_hosts"`
}

type SlackTenantConditionBody struct {
	WorkspaceNames []string `json:"workspaceNames,omitempty" tfsdk:"workspace_names"`
}

type OpenAITenantConditionBody struct {
	AccountIds []string `json:"accountIds,omitempty" tfsdk:"account_ids"`
	Domains    []string `json:"domains,omitempty" tfsdk:"domains"`
	PlanTypes  []string `json:"planTypes,omitempty" tfsdk:"plan_types"`
	Structures []string `json:"structures,omitempty" tfsdk:"structures"`
}

type GitHubTenantConditionBody struct {
	AccountIds []string `json:"accountIds,omitempty" tfsdk:"account_ids"`
}

type ClaudeAITenantConditionBody struct {
	AccountIds []string `json:"accountIds,omitempty" tfsdk:"account_ids"`
	Domains    []string `json:"domains,omitempty" tfsdk:"domains"`
}

type ApplicationsAPI struct {
	Saas              *SaasAPI              `json:"saas,omitempty" tfsdk:"saas"`
	Private           *PrivateAPI           `json:"private,omitempty" tfsdk:"private"`
	NonWeb            *NonWebAPI            `json:"nonWeb,omitempty" tfsdk:"non_web"`
	LocalDesktop      *LocalDesktopAPI      `json:"localDesktop,omitempty" tfsdk:"local_desktop"`
	ApplicationGroups *ApplicationGroupsAPI `json:"applicationGroups,omitempty" tfsdk:"application_groups"`
	TenantConditions  *TenantConditionsAPI  `json:"tenantConditions,omitempty" tfsdk:"tenant_conditions"`
}

type SaasAPI struct {
	AccessMode string           `json:"accessMode" tfsdk:"access_mode"`
	Specific   *SaasSpecificAPI `json:"specific,omitempty" tfsdk:"specific"`
}

type SaasSpecificAPI struct {
	ApplicationIds     shared.EntityRefs `json:"applicationIds,omitempty" tfsdk:"application_ids"`
	Urls               UrlPatterns       `json:"urls,omitempty" tfsdk:"urls"`
	WebClassifications []string          `json:"webClassifications,omitempty" tfsdk:"web_classifications"`
}

type PrivateAPI struct {
	AccessMode string              `json:"accessMode" tfsdk:"access_mode"`
	Specific   *PrivateSpecificAPI `json:"specific,omitempty" tfsdk:"specific"`
}

type PrivateSpecificAPI struct {
	ApplicationIds shared.EntityRefs `json:"applicationIds,omitempty" tfsdk:"application_ids"`
}

type NonWebAPI struct {
	AccessMode            string             `json:"accessMode" tfsdk:"access_mode"`
	AllowManualConnection *bool              `json:"allowManualConnection,omitempty" tfsdk:"allow_manual_connection"`
	Specific              *NonWebSpecificAPI `json:"specific,omitempty" tfsdk:"specific"`
}

type NonWebSpecificAPI struct {
	ApplicationIds shared.EntityRefs `json:"applicationIds,omitempty" tfsdk:"application_ids"`
}

type LocalDesktopAPI struct {
	AccessMode string                   `json:"accessMode" tfsdk:"access_mode"`
	Specific   *LocalDesktopSpecificAPI `json:"specific,omitempty" tfsdk:"specific"`
}

type LocalDesktopSpecificAPI struct {
	ApplicationIds shared.EntityRefs `json:"applicationIds,omitempty" tfsdk:"application_ids"`
}

type ApplicationGroupsAPI struct {
	AccessMode string                        `json:"accessMode" tfsdk:"access_mode"`
	Specific   *ApplicationGroupsSpecificAPI `json:"specific,omitempty" tfsdk:"specific"`
}

type ApplicationGroupsSpecificAPI struct {
	ApplicationGroupIds shared.EntityRefs `json:"applicationGroupIds,omitempty" tfsdk:"application_group_ids"`
}

type TenantConditionsAPI struct {
	Google             *GoogleTenantConditionAPI             `json:"google,omitempty" tfsdk:"google"`
	GoogleCloudConsole *GoogleCloudConsoleTenantConditionAPI `json:"googleCloudConsole,omitempty" tfsdk:"google_cloud_console"`
	AWS                *AwsTenantConditionAPI                `json:"aws,omitempty" tfsdk:"aws"`
	Microsoft365       *Microsoft365TenantConditionAPI       `json:"microsoft365,omitempty" tfsdk:"microsoft365"`
	Slack              *SlackTenantConditionAPI              `json:"slack,omitempty" tfsdk:"slack"`
	Openai             *OpenAITenantConditionAPI             `json:"openai,omitempty" tfsdk:"openai"`
	Github             *GitHubTenantConditionAPI             `json:"github,omitempty" tfsdk:"github"`
	Claudeai           *ClaudeAITenantConditionAPI           `json:"claudeai,omitempty" tfsdk:"claudeai"`
	Apps               map[string]AppTenantCondition         `json:"apps,omitempty" tfsdk:"apps"`
}

type GoogleTenantConditionAPI struct {
	Domains []string `json:"domains,omitempty" tfsdk:"domains"`
}

type GoogleCloudConsoleTenantConditionAPI struct {
	Domains []string `json:"domains,omitempty" tfsdk:"domains"`
}

type AwsTenantConditionAPI struct {
	AccountIds []string `json:"accountIds,omitempty" tfsdk:"account_ids"`
	Regions    []string `json:"regions,omitempty" tfsdk:"regions"`
}

type Microsoft365TenantConditionAPI struct {
	Domains       []string `json:"domains,omitempty" tfsdk:"domains"`
	ResourceHosts []string `json:"resourceHosts,omitempty" tfsdk:"resource_hosts"`
}

type SlackTenantConditionAPI struct {
	WorkspaceNames []string `json:"workspaceNames,omitempty" tfsdk:"workspace_names"`
}

type OpenAITenantConditionAPI struct {
	AccountIds []string `json:"accountIds,omitempty" tfsdk:"account_ids"`
	Domains    []string `json:"domains,omitempty" tfsdk:"domains"`
	PlanTypes  []string `json:"planTypes,omitempty" tfsdk:"plan_types"`
	Structures []string `json:"structures,omitempty" tfsdk:"structures"`
}

type GitHubTenantConditionAPI struct {
	AccountIds []string `json:"accountIds,omitempty" tfsdk:"account_ids"`
}

type ClaudeAITenantConditionAPI struct {
	AccountIds []string `json:"accountIds,omitempty" tfsdk:"account_ids"`
	Domains    []string `json:"domains,omitempty" tfsdk:"domains"`
}

// Keyed by application name, for example "zoom". The same shape both ways.
type AppTenantCondition struct {
	Domains []string `json:"domains,omitempty" tfsdk:"domains"`
}

type Access struct {
	Action                        string               `json:"action" tfsdk:"action"`
	UserPrompt                    *AccessUserPrompt    `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
	CustomDialogText              *AccessDialogText    `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
	EnforceRedirect               *EnforceRedirect     `json:"enforceRedirect,omitempty" tfsdk:"enforce_redirect"`
	EnforceRedirectDialogText     *AccessDialogText    `json:"enforceRedirectDialogText,omitempty" tfsdk:"enforce_redirect_dialog_text"`
	MfaRequired                   *bool                `json:"mfaRequired,omitempty" tfsdk:"mfa_required"`
	AuthenticationDurationMinutes *string              `json:"authenticationDurationMinutes,omitempty" tfsdk:"authentication_duration_minutes"`
	OpenInPrismaBrowser           *OpenInPrismaBrowser `json:"openInPrismaBrowser,omitempty" tfsdk:"open_in_prisma_browser"`
	AddressBarLabel               *string              `json:"addressBarLabel,omitempty" tfsdk:"address_bar_label"`
	CustomLabel                   *CustomLabel         `json:"customLabel,omitempty" tfsdk:"custom_label"`
	WebpageFrame                  *WebpageFrame        `json:"webpageFrame,omitempty" tfsdk:"webpage_frame"`
}

type AccessUserPrompt struct {
	Mode            string  `json:"mode" tfsdk:"mode"`
	DurationMinutes *string `json:"durationMinutes,omitempty" tfsdk:"duration_minutes"`
}

type AccessDialogText struct {
	Title        string                        `json:"title" tfsdk:"title"`
	Description  *string                       `json:"description,omitempty" tfsdk:"description"`
	ExternalLink *AccessDialogTextExternalLink `json:"externalLink,omitempty" tfsdk:"external_link"`
}

type AccessDialogTextExternalLink struct {
	Label string `json:"label" tfsdk:"label"`
	URL   string `json:"url" tfsdk:"url"`
}

type EnforceRedirect struct {
	URL          string  `json:"url" tfsdk:"url"`
	RedirectMode *string `json:"redirectMode,omitempty" tfsdk:"redirect_mode"`
	AutoRedirect *bool   `json:"autoRedirect,omitempty" tfsdk:"auto_redirect"`
}

type OpenInPrismaBrowser struct {
	RedirectToPrismaBrowser     *bool             `json:"redirectToPrismaBrowser" tfsdk:"redirect_to_prisma_browser"`
	AutoRedirectToPrismaBrowser *bool             `json:"autoRedirectToPrismaBrowser,omitempty" tfsdk:"auto_redirect_to_prisma_browser"`
	CustomDialogText            *AccessDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type CustomLabel struct {
	Name  *string `json:"name,omitempty" tfsdk:"name"`
	Color string  `json:"color" tfsdk:"color"`
	Icon  string  `json:"icon" tfsdk:"icon"`
}

type WebpageFrame struct {
	Color string  `json:"color" tfsdk:"color"`
	Text  *string `json:"text,omitempty" tfsdk:"text"`
}

type DataControls struct {
	DeveloperToolsOnWebPages  *AllowBlockControl                `json:"developerToolsOnWebPages,omitempty" tfsdk:"developer_tools_on_web_pages"`
	Camera                    *AllowBlockControl                `json:"camera,omitempty" tfsdk:"camera"`
	Microphone                *AllowBlockControl                `json:"microphone,omitempty" tfsdk:"microphone"`
	Screenshot                *ScreenshotControl                `json:"screenshot,omitempty" tfsdk:"screenshot"`
	WebUserInteraction        *WebUserInteractionControl        `json:"webUserInteraction,omitempty" tfsdk:"web_user_interaction"`
	ReadOnlyWebpage           *FormSubmissionControl            `json:"readOnlyWebpage,omitempty" tfsdk:"read_only_webpage"`
	LivePageScanning          *LivePageScanningControl          `json:"livePageScanning,omitempty" tfsdk:"live_page_scanning"`
	WebpageWatermarking       *WatermarkControl                 `json:"webpageWatermarking,omitempty" tfsdk:"webpage_watermarking"`
	Clipboard                 *ClipboardControl                 `json:"clipboard,omitempty" tfsdk:"clipboard"`
	TypingGuard               *SanitizingContentControl         `json:"typingGuard,omitempty" tfsdk:"typing_guard"`
	MaliciousFileProtection   *MaliciousFileProtectionControl   `json:"maliciousFileProtection,omitempty" tfsdk:"malicious_file_protection"`
	PromptInjectionProtection *PromptInjectionProtectionControl `json:"promptInjectionProtection,omitempty" tfsdk:"prompt_injection_protection"`
	WebpageDataMasking        *WebpageDataMaskingControl        `json:"webpageDataMasking,omitempty" tfsdk:"webpage_data_masking"`
	GenAIPrompt               *GenAIPromptControl               `json:"genAIPrompt,omitempty" tfsdk:"gen_aiprompt"`
	Print                     *PrintControl                     `json:"print,omitempty" tfsdk:"print"`
	FileProtection            *FileProtectionControl            `json:"fileProtection,omitempty" tfsdk:"file_protection"`
	CustomHttpHeader          *CustomHttpHeaderControl          `json:"customHttpHeader,omitempty" tfsdk:"custom_http_header"`
	UserAgent                 *UserAgentControl                 `json:"userAgent,omitempty" tfsdk:"user_agent"`
}

type CustomHttpHeaderControl struct {
	Mode              string  `json:"mode" tfsdk:"mode"`
	CustomHeaderName  *string `json:"customHeaderName,omitempty" tfsdk:"custom_header_name"`
	CustomHeaderValue *string `json:"customHeaderValue,omitempty" tfsdk:"custom_header_value"`
}

type UserAgentControl struct {
	Mode                string  `json:"mode" tfsdk:"mode"`
	AdditionalComponent *string `json:"additionalComponent,omitempty" tfsdk:"additional_component"`
}

type AllowBlockControl struct {
	Action string `json:"action" tfsdk:"action"`
}

type ScreenshotControl struct {
	Action                       string      `json:"action" tfsdk:"action"`
	UserPrompt                   *UserPrompt `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
	AllowBrowserSnippingTool     *bool       `json:"allowBrowserSnippingTool,omitempty" tfsdk:"allow_browser_snipping_tool"`
	AllowSpecificScreenShareApps *bool       `json:"allowSpecificScreenShareApps,omitempty" tfsdk:"allow_specific_screen_share_apps"`
	AllowedApplicationIds        []string    `json:"allowedApplicationIds,omitempty" tfsdk:"allowed_application_ids"`
}

type UserPrompt struct {
	Mode            string  `json:"mode" tfsdk:"mode"`
	DurationMinutes *string `json:"durationMinutes,omitempty" tfsdk:"duration_minutes"`
}

type WebUserInteractionControl struct {
	Action    string                                   `json:"action" tfsdk:"action"`
	Selectors []WebUserInteractionControlSelectorsItem `json:"selectors,omitempty" tfsdk:"selectors"`
}

type WebUserInteractionControlSelectorsItem struct {
	Name     string  `json:"name" tfsdk:"name"`
	Selector string  `json:"selector" tfsdk:"selector"`
	Action   *string `json:"action,omitempty" tfsdk:"action"`
}

type FormSubmissionControl struct {
	Action           string            `json:"action" tfsdk:"action"`
	AllowLoginForms  *bool             `json:"allowLoginForms,omitempty" tfsdk:"allow_login_forms"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type CustomDialogText struct {
	Title        string                        `json:"title" tfsdk:"title"`
	Description  *string                       `json:"description,omitempty" tfsdk:"description"`
	ExternalLink *CustomDialogTextExternalLink `json:"externalLink,omitempty" tfsdk:"external_link"`
}

type CustomDialogTextExternalLink struct {
	Label string `json:"label" tfsdk:"label"`
	URL   string `json:"url" tfsdk:"url"`
}

type LivePageScanningControl struct {
	Action              string               `json:"action" tfsdk:"action"`
	CustomDialogText    *CustomDialogText    `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
	ClipboardProtection *ClipboardProtection `json:"clipboardProtection,omitempty" tfsdk:"clipboard_protection"`
}

type ClipboardProtection struct {
	Active bool `json:"active" tfsdk:"active"`
}

type WatermarkControl struct {
	Action   string                    `json:"action" tfsdk:"action"`
	Settings *WatermarkControlSettings `json:"settings,omitempty" tfsdk:"settings"`
}

type WatermarkControlSettings struct {
	OpacityPercentage *int64  `json:"opacityPercentage,omitempty" tfsdk:"opacity_percentage"`
	RotationDegrees   *string `json:"rotationDegrees,omitempty" tfsdk:"rotation_degrees"`
	DensityLevel      *string `json:"densityLevel,omitempty" tfsdk:"density_level"`
	LogoColor         *string `json:"logoColor,omitempty" tfsdk:"logo_color"`
	ShowCompanyLogo   *bool   `json:"showCompanyLogo,omitempty" tfsdk:"show_company_logo"`
	ShowTextDetails   *bool   `json:"showTextDetails,omitempty" tfsdk:"show_text_details"`
	ShowQrCode        *bool   `json:"showQrCode,omitempty" tfsdk:"show_qr_code"`
}

type ClipboardControl struct {
	DataIn  *ClipboardControlOptions `json:"dataIn,omitempty" tfsdk:"data_in"`
	DataOut *ClipboardControlOptions `json:"dataOut,omitempty" tfsdk:"data_out"`
}

type ClipboardControlOptions struct {
	Active           bool              `json:"active" tfsdk:"active"`
	Action           *string           `json:"action,omitempty" tfsdk:"action"`
	ExcludeOmnibox   *bool             `json:"excludeOmnibox,omitempty" tfsdk:"exclude_omnibox"`
	UserPrompt       *UserPrompt       `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type SanitizingContentControl struct {
	Action           string            `json:"action" tfsdk:"action"`
	UserPrompt       *UserPrompt       `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type MaliciousFileProtectionControl struct {
	Action                    string            `json:"action" tfsdk:"action"`
	DetectionAction           *string           `json:"detectionAction,omitempty" tfsdk:"detection_action"`
	Provider                  *string           `json:"provider,omitempty" tfsdk:"provider"`
	ScanConfigurationId       *string           `json:"scanConfigurationId,omitempty" tfsdk:"scan_configuration_id"`
	ScanDownloads             *bool             `json:"scanDownloads,omitempty" tfsdk:"scan_downloads"`
	ScanUploads               *bool             `json:"scanUploads,omitempty" tfsdk:"scan_uploads"`
	BlockOnScanError          *bool             `json:"blockOnScanError,omitempty" tfsdk:"block_on_scan_error"`
	BlockOversizedFiles       *bool             `json:"blockOversizedFiles,omitempty" tfsdk:"block_oversized_files"`
	BlockUnsupportedFileTypes *bool             `json:"blockUnsupportedFileTypes,omitempty" tfsdk:"block_unsupported_file_types"`
	CustomDialogText          *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type PromptInjectionProtectionControl struct {
	Action              string            `json:"action" tfsdk:"action"`
	SecurityProfileName *string           `json:"securityProfileName,omitempty" tfsdk:"security_profile_name"`
	BlockOnScanError    *bool             `json:"blockOnScanError,omitempty" tfsdk:"block_on_scan_error"`
	CustomDialogText    *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type WebpageDataMaskingControl struct {
	Action                string      `json:"action" tfsdk:"action"`
	MaskType              *string     `json:"maskType,omitempty" tfsdk:"mask_type"`
	VisibleCharacterCount *string     `json:"visibleCharacterCount,omitempty" tfsdk:"visible_character_count"`
	UserPrompt            *UserPrompt `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
}

type GenAIPromptControl struct {
	Action           string            `json:"action" tfsdk:"action"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type PrintControl struct {
	Action           string            `json:"action" tfsdk:"action"`
	UserPrompt       *UserPrompt       `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type FileProtectionControl struct {
	FileDownload *FileDownloadControl `json:"fileDownload,omitempty" tfsdk:"file_download"`
	FileUpload   *FileUploadControl   `json:"fileUpload,omitempty" tfsdk:"file_upload"`
}

// applyOn is dropped from the schema: the service derives it from whether
// filters are present and never returns "any". The field stays here because
// the write path still sends it — see generator_config.yml.
type FileDownloadControl struct {
	Action               string              `json:"action" tfsdk:"action"`
	CloudStorageProvider *string             `json:"cloudStorageProvider,omitempty" tfsdk:"cloud_storage_provider"`
	ApplyOn              *string             `json:"applyOn,omitempty" tfsdk:"-"`
	FileTypeFilter       *FileTypeFilter     `json:"fileTypeFilter,omitempty" tfsdk:"file_type_filter"`
	FileSizeLimit        *FileSizeLimit      `json:"fileSizeLimit,omitempty" tfsdk:"file_size_limit"`
	FileSha256Filter     *FileSha256Filter   `json:"fileSha256Filter,omitempty" tfsdk:"file_sha256filter"`
	FileMipLabelFilter   *FileMipLabelFilter `json:"fileMipLabelFilter,omitempty" tfsdk:"file_mip_label_filter"`
	BeforeDownload       *BeforeFileAction   `json:"beforeDownload,omitempty" tfsdk:"before_download"`
	CustomDialogText     *CustomDialogText   `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type FileTypeFilter struct {
	Operator         string   `json:"operator" tfsdk:"operator"`
	PredefinedTypes  []string `json:"predefinedTypes,omitempty" tfsdk:"predefined_types"`
	CustomExtensions []string `json:"customExtensions,omitempty" tfsdk:"custom_extensions"`
}

type FileSizeLimit struct {
	Operator string `json:"operator" tfsdk:"operator"`
	Value    int64  `json:"value" tfsdk:"value"`
	Unit     string `json:"unit" tfsdk:"unit"`
}

type FileSha256Filter struct {
	Operator string   `json:"operator" tfsdk:"operator"`
	Hashes   []string `json:"hashes,omitempty" tfsdk:"hashes"`
}

type FileMipLabelFilter struct {
	Operator string   `json:"operator" tfsdk:"operator"`
	Labels   []string `json:"labels,omitempty" tfsdk:"labels"`
}

type BeforeFileAction struct {
	UserPrompt  *UserPrompt `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
	MfaRequired *bool       `json:"mfaRequired,omitempty" tfsdk:"mfa_required"`
}

type FileUploadControl struct {
	Action             string              `json:"action" tfsdk:"action"`
	ApplyOn            *string             `json:"applyOn,omitempty" tfsdk:"-"`
	FileTypeFilter     *FileTypeFilter     `json:"fileTypeFilter,omitempty" tfsdk:"file_type_filter"`
	FileSizeLimit      *FileSizeLimit      `json:"fileSizeLimit,omitempty" tfsdk:"file_size_limit"`
	FileSha256Filter   *FileSha256Filter   `json:"fileSha256Filter,omitempty" tfsdk:"file_sha256filter"`
	FileMipLabelFilter *FileMipLabelFilter `json:"fileMipLabelFilter,omitempty" tfsdk:"file_mip_label_filter"`
	BeforeUpload       *BeforeFileAction   `json:"beforeUpload,omitempty" tfsdk:"before_upload"`
	CustomDialogText   *CustomDialogText   `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type LoginControls struct {
	FormLogin    *FormLoginControl    `json:"formLogin,omitempty" tfsdk:"form_login"`
	PasskeyLogin *PasskeyLoginControl `json:"passkeyLogin,omitempty" tfsdk:"passkey_login"`
	IdpLogin     *IdpLoginControl     `json:"idpLogin,omitempty" tfsdk:"idp_login"`
	SocialLogin  *SocialLoginControl  `json:"socialLogin,omitempty" tfsdk:"social_login"`
}

type FormLoginControl struct {
	Action                  string            `json:"action" tfsdk:"action"`
	Domains                 []string          `json:"domains,omitempty" tfsdk:"domains"`
	UserPrompt              *UserPrompt       `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
	MfaRequired             *bool             `json:"mfaRequired,omitempty" tfsdk:"mfa_required"`
	AccountProtection       *bool             `json:"accountProtection,omitempty" tfsdk:"account_protection"`
	SharedAccountProtection *bool             `json:"sharedAccountProtection,omitempty" tfsdk:"shared_account_protection"`
	CustomDialogText        *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type PasskeyLoginControl struct {
	Action           string            `json:"action" tfsdk:"action"`
	MfaRequired      *bool             `json:"mfaRequired,omitempty" tfsdk:"mfa_required"`
	UserPrompt       *UserPrompt       `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type IdpLoginControl struct {
	Action           string            `json:"action" tfsdk:"action"`
	Providers        []string          `json:"providers,omitempty" tfsdk:"providers"`
	UserPrompt       *UserPrompt       `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type SocialLoginControl struct {
	Action               string            `json:"action" tfsdk:"action"`
	Providers            []string          `json:"providers,omitempty" tfsdk:"providers"`
	GoogleAllowedDomains []string          `json:"googleAllowedDomains,omitempty" tfsdk:"google_allowed_domains"`
	UserPrompt           *UserPrompt       `json:"userPrompt,omitempty" tfsdk:"user_prompt"`
	MfaRequired          *bool             `json:"mfaRequired,omitempty" tfsdk:"mfa_required"`
	CustomDialogText     *CustomDialogText `json:"customDialogText,omitempty" tfsdk:"custom_dialog_text"`
}

type Tracking struct {
	LogLevel             string  `json:"logLevel" tfsdk:"log_level"`
	ShouldLogQueryParams *bool   `json:"shouldLogQueryParams,omitempty" tfsdk:"should_log_query_params"`
	EvidenceType         *string `json:"evidenceType,omitempty" tfsdk:"evidence_type"`
	SessionRecording     *bool   `json:"sessionRecording,omitempty" tfsdk:"session_recording"`
	ShouldLogGenAiPrompt *bool   `json:"shouldLogGenAiPrompt,omitempty" tfsdk:"should_log_gen_ai_prompt"`
	DataSnippet          *bool   `json:"dataSnippet,omitempty" tfsdk:"data_snippet"`
	EvidenceStorage      *bool   `json:"evidenceStorage,omitempty" tfsdk:"evidence_storage"`
}

// Written as "profileId": "<id>", read back as "profile": {id, name}. The
// decode in dlpprofile.go folds the read form into ProfileId.
type Dlp struct {
	ProfileId           *string        `json:"profileId,omitempty" tfsdk:"profile_id"`
	Profile             *DlpProfileRef `json:"profile,omitempty" tfsdk:"-"`
	DetectionConfidence *string        `json:"detectionConfidence,omitempty" tfsdk:"detection_confidence"`
}
