// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package accessanddatarule

import (
	"github.com/PaloAltoNetworks/terraform-provider-pb/internal/provider/shared"
)

// The wire types. Shapes come from cloud-apps' ogen types
// (apps/services/device-service/internal/controllers/mtlsopenapi/generated/
// oas_schemas_gen.go); the field set comes from apispec.yml, which is
// production's contract and a strict subset of what cloud-apps serves.
//
// Plain Go types only. A framework type here marshals as its internal struct
// and the API answers `decode field "name": unexpected byte 123 '{'` — see
// KNOWN_ISSUES.md #10. body_test.go asserts the produced JSON.
//
// Pointers are the optional fields: the pointer distinguishes "not configured"
// from "set to the zero value".

// Body is the POST/PUT payload. Both endpoints take the same shape.
type Body struct {
	Name                string            `json:"name"`
	Mode                string            `json:"mode"`
	Description         *string           `json:"description,omitempty"`
	AuthenticationState *string           `json:"authenticationState,omitempty"`
	Scope               *shared.ScopeBody `json:"scope,omitempty"`
	Applications        ApplicationsBody  `json:"applications"`
	Access              Access            `json:"access"`
	DataControls        *DataControls     `json:"dataControls,omitempty"`
	LoginControls       *LoginControls    `json:"loginControls,omitempty"`
	Tracking            Tracking          `json:"tracking"`
}

// Response is the GET body. Almost everything is a pointer because the by-id
// read marks all of it optional.
type Response struct {
	Id                  string             `json:"id"`
	Name                string             `json:"name"`
	Mode                string             `json:"mode"`
	Priority            int64              `json:"priority"`
	Description         *string            `json:"description"`
	AuthenticationState *string            `json:"authenticationState"`
	Scope               shared.ScopeAPI    `json:"scope"`
	Section             *shared.SectionRef `json:"section"`
	Applications        *ApplicationsAPI   `json:"applications"`
	Access              *Access            `json:"access"`
	DataControls        *DataControls      `json:"dataControls"`
	LoginControls       *LoginControls     `json:"loginControls"`
	Tracking            *Tracking          `json:"tracking"`
}

// applications is the one subtree whose read shape differs from its write
// shape: ids come back read-expanded as {id,name} objects (shared.EntityRefs
// collapses both forms) and saas urls come back as plain strings. access,
// dataControls, loginControls and tracking round-trip unchanged, so one type
// each serves both directions.

type ApplicationsBody struct {
	Saas              *SaasBody              `json:"saas,omitempty"`
	Private           *PrivateBody           `json:"private,omitempty"`
	NonWeb            *NonWebBody            `json:"nonWeb,omitempty"`
	LocalDesktop      *LocalDesktopBody      `json:"localDesktop,omitempty"`
	ApplicationGroups *ApplicationGroupsBody `json:"applicationGroups,omitempty"`
	TenantConditions  *TenantConditionsBody  `json:"tenantConditions,omitempty"`
}

type SaasBody struct {
	AccessMode string            `json:"accessMode"`
	Specific   *SaasSpecificBody `json:"specific,omitempty"`
}

type SaasSpecificBody struct {
	ApplicationIds     []string       `json:"applicationIds,omitempty"`
	Urls               []UrlInputBody `json:"urls,omitempty"`
	WebClassifications []string       `json:"webClassifications,omitempty"`
}

type UrlInputBody struct {
	URL        string `json:"url"`
	StrictMode *bool  `json:"strict_mode,omitempty"`
}

type PrivateBody struct {
	AccessMode string               `json:"accessMode"`
	Specific   *PrivateSpecificBody `json:"specific,omitempty"`
}

type PrivateSpecificBody struct {
	ApplicationIds []string `json:"applicationIds,omitempty"`
}

type NonWebBody struct {
	AccessMode            string              `json:"accessMode"`
	AllowManualConnection *bool               `json:"allowManualConnection,omitempty"`
	Specific              *NonWebSpecificBody `json:"specific,omitempty"`
}

type NonWebSpecificBody struct {
	ApplicationIds []string `json:"applicationIds,omitempty"`
}

type LocalDesktopBody struct {
	AccessMode string                    `json:"accessMode"`
	Specific   *LocalDesktopSpecificBody `json:"specific,omitempty"`
}

type LocalDesktopSpecificBody struct {
	ApplicationIds []string `json:"applicationIds,omitempty"`
}

type ApplicationGroupsBody struct {
	AccessMode string                         `json:"accessMode"`
	Specific   *ApplicationGroupsSpecificBody `json:"specific,omitempty"`
}

type ApplicationGroupsSpecificBody struct {
	ApplicationGroupIds []string `json:"applicationGroupIds,omitempty"`
}

type TenantConditionsBody struct {
	Google             *GoogleTenantConditionBody             `json:"google,omitempty"`
	GoogleCloudConsole *GoogleCloudConsoleTenantConditionBody `json:"googleCloudConsole,omitempty"`
	AWS                *AwsTenantConditionBody                `json:"aws,omitempty"`
	Microsoft365       *Microsoft365TenantConditionBody       `json:"microsoft365,omitempty"`
	Slack              *SlackTenantConditionBody              `json:"slack,omitempty"`
	Openai             *OpenAITenantConditionBody             `json:"openai,omitempty"`
	Github             *GitHubTenantConditionBody             `json:"github,omitempty"`
	Claudeai           *ClaudeAITenantConditionBody           `json:"claudeai,omitempty"`
}

type GoogleTenantConditionBody struct {
	Domains []string `json:"domains,omitempty"`
}

type GoogleCloudConsoleTenantConditionBody struct {
	Domains []string `json:"domains,omitempty"`
}

type AwsTenantConditionBody struct {
	AccountIds []string `json:"accountIds,omitempty"`
	Regions    []string `json:"regions,omitempty"`
}

type Microsoft365TenantConditionBody struct {
	Domains       []string `json:"domains,omitempty"`
	ResourceHosts []string `json:"resourceHosts,omitempty"`
}

type SlackTenantConditionBody struct {
	WorkspaceNames []string `json:"workspaceNames,omitempty"`
}

type OpenAITenantConditionBody struct {
	AccountIds []string `json:"accountIds,omitempty"`
	Domains    []string `json:"domains,omitempty"`
}

type GitHubTenantConditionBody struct {
	AccountIds []string `json:"accountIds,omitempty"`
}

type ClaudeAITenantConditionBody struct {
	AccountIds []string `json:"accountIds,omitempty"`
	Domains    []string `json:"domains,omitempty"`
}

type ApplicationsAPI struct {
	Saas              *SaasAPI              `json:"saas,omitempty"`
	Private           *PrivateAPI           `json:"private,omitempty"`
	NonWeb            *NonWebAPI            `json:"nonWeb,omitempty"`
	LocalDesktop      *LocalDesktopAPI      `json:"localDesktop,omitempty"`
	ApplicationGroups *ApplicationGroupsAPI `json:"applicationGroups,omitempty"`
	TenantConditions  *TenantConditionsAPI  `json:"tenantConditions,omitempty"`
}

type SaasAPI struct {
	AccessMode string           `json:"accessMode"`
	Specific   *SaasSpecificAPI `json:"specific,omitempty"`
}

type SaasSpecificAPI struct {
	ApplicationIds     shared.EntityRefs `json:"applicationIds,omitempty"`
	Urls               []string          `json:"urls,omitempty"`
	WebClassifications []string          `json:"webClassifications,omitempty"`
}

type PrivateAPI struct {
	AccessMode string              `json:"accessMode"`
	Specific   *PrivateSpecificAPI `json:"specific,omitempty"`
}

type PrivateSpecificAPI struct {
	ApplicationIds shared.EntityRefs `json:"applicationIds,omitempty"`
}

type NonWebAPI struct {
	AccessMode            string             `json:"accessMode"`
	AllowManualConnection *bool              `json:"allowManualConnection,omitempty"`
	Specific              *NonWebSpecificAPI `json:"specific,omitempty"`
}

type NonWebSpecificAPI struct {
	ApplicationIds shared.EntityRefs `json:"applicationIds,omitempty"`
}

type LocalDesktopAPI struct {
	AccessMode string                   `json:"accessMode"`
	Specific   *LocalDesktopSpecificAPI `json:"specific,omitempty"`
}

type LocalDesktopSpecificAPI struct {
	ApplicationIds shared.EntityRefs `json:"applicationIds,omitempty"`
}

type ApplicationGroupsAPI struct {
	AccessMode string                        `json:"accessMode"`
	Specific   *ApplicationGroupsSpecificAPI `json:"specific,omitempty"`
}

type ApplicationGroupsSpecificAPI struct {
	ApplicationGroupIds shared.EntityRefs `json:"applicationGroupIds,omitempty"`
}

type TenantConditionsAPI struct {
	Google             *GoogleTenantConditionAPI             `json:"google,omitempty"`
	GoogleCloudConsole *GoogleCloudConsoleTenantConditionAPI `json:"googleCloudConsole,omitempty"`
	AWS                *AwsTenantConditionAPI                `json:"aws,omitempty"`
	Microsoft365       *Microsoft365TenantConditionAPI       `json:"microsoft365,omitempty"`
	Slack              *SlackTenantConditionAPI              `json:"slack,omitempty"`
	Openai             *OpenAITenantConditionAPI             `json:"openai,omitempty"`
	Github             *GitHubTenantConditionAPI             `json:"github,omitempty"`
	Claudeai           *ClaudeAITenantConditionAPI           `json:"claudeai,omitempty"`
}

type GoogleTenantConditionAPI struct {
	Domains []string `json:"domains,omitempty"`
}

type GoogleCloudConsoleTenantConditionAPI struct {
	Domains []string `json:"domains,omitempty"`
}

type AwsTenantConditionAPI struct {
	AccountIds []string `json:"accountIds,omitempty"`
	Regions    []string `json:"regions,omitempty"`
}

type Microsoft365TenantConditionAPI struct {
	Domains       []string `json:"domains,omitempty"`
	ResourceHosts []string `json:"resourceHosts,omitempty"`
}

type SlackTenantConditionAPI struct {
	WorkspaceNames []string `json:"workspaceNames,omitempty"`
}

type OpenAITenantConditionAPI struct {
	AccountIds []string `json:"accountIds,omitempty"`
	Domains    []string `json:"domains,omitempty"`
}

type GitHubTenantConditionAPI struct {
	AccountIds []string `json:"accountIds,omitempty"`
}

type ClaudeAITenantConditionAPI struct {
	AccountIds []string `json:"accountIds,omitempty"`
	Domains    []string `json:"domains,omitempty"`
}

type Access struct {
	Action                        string               `json:"action"`
	UserPrompt                    *AccessUserPrompt    `json:"userPrompt,omitempty"`
	CustomDialogText              *AccessDialogText    `json:"customDialogText,omitempty"`
	EnforceRedirect               *EnforceRedirect     `json:"enforceRedirect,omitempty"`
	EnforceRedirectDialogText     *AccessDialogText    `json:"enforceRedirectDialogText,omitempty"`
	MfaRequired                   *string              `json:"mfaRequired,omitempty"`
	AuthenticationDurationMinutes *string              `json:"authenticationDurationMinutes,omitempty"`
	OpenInPrismaBrowser           *OpenInPrismaBrowser `json:"openInPrismaBrowser,omitempty"`
	AddressBarLabel               *string              `json:"addressBarLabel,omitempty"`
	CustomLabel                   *CustomLabel         `json:"customLabel,omitempty"`
	WebpageFrame                  *WebpageFrame        `json:"webpageFrame,omitempty"`
}

type AccessUserPrompt struct {
	Mode            string  `json:"mode"`
	DurationMinutes *string `json:"durationMinutes,omitempty"`
}

type AccessDialogText struct {
	Title        string                        `json:"title"`
	Description  *string                       `json:"description,omitempty"`
	ExternalLink *AccessDialogTextExternalLink `json:"externalLink,omitempty"`
}

type AccessDialogTextExternalLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

type EnforceRedirect struct {
	URL          string `json:"url"`
	AutoRedirect *bool  `json:"autoRedirect,omitempty"`
}

type OpenInPrismaBrowser struct {
	RedirectToPrismaBrowser     string            `json:"redirectToPrismaBrowser"`
	AutoRedirectToPrismaBrowser *bool             `json:"autoRedirectToPrismaBrowser,omitempty"`
	CustomDialogText            *AccessDialogText `json:"customDialogText,omitempty"`
}

type CustomLabel struct {
	Name  *string `json:"name,omitempty"`
	Color string  `json:"color"`
	Icon  string  `json:"icon"`
}

type WebpageFrame struct {
	Color string  `json:"color"`
	Text  *string `json:"text,omitempty"`
}

type DataControls struct {
	DeveloperToolsOnWebPages *AllowBlockControl              `json:"developerToolsOnWebPages,omitempty"`
	Camera                   *AllowBlockControl              `json:"camera,omitempty"`
	Microphone               *AllowBlockControl              `json:"microphone,omitempty"`
	Screenshot               *ScreenshotControl              `json:"screenshot,omitempty"`
	WebUserInteraction       *WebUserInteractionControl      `json:"webUserInteraction,omitempty"`
	ReadOnlyWebpage          *FormSubmissionControl          `json:"readOnlyWebpage,omitempty"`
	LivePageScanning         *LivePageScanningControl        `json:"livePageScanning,omitempty"`
	WebpageWatermarking      *WatermarkControl               `json:"webpageWatermarking,omitempty"`
	Clipboard                *ClipboardControl               `json:"clipboard,omitempty"`
	TypingGuard              *SanitizingContentControl       `json:"typingGuard,omitempty"`
	MaliciousFileProtection  *MaliciousFileProtectionControl `json:"maliciousFileProtection,omitempty"`
	WebpageDataMasking       *WebpageDataMaskingControl      `json:"webpageDataMasking,omitempty"`
	GenAIPrompt              *GenAIPromptControl             `json:"genAIPrompt,omitempty"`
	Print                    *PrintControl                   `json:"print,omitempty"`
	DlpProfileId             *string                         `json:"dlpProfileId,omitempty"`
	FileProtection           *FileProtectionControl          `json:"fileProtection,omitempty"`
}

type AllowBlockControl struct {
	Action string `json:"action"`
}

type ScreenshotControl struct {
	Action                       string      `json:"action"`
	UserPrompt                   *UserPrompt `json:"userPrompt,omitempty"`
	AllowBrowserSnippingTool     *bool       `json:"allowBrowserSnippingTool,omitempty"`
	AllowSpecificScreenShareApps *bool       `json:"allowSpecificScreenShareApps,omitempty"`
	AllowedApplicationIds        []string    `json:"allowedApplicationIds,omitempty"`
}

type UserPrompt struct {
	Mode            string  `json:"mode"`
	DurationMinutes *string `json:"durationMinutes,omitempty"`
}

type WebUserInteractionControl struct {
	Action    string                                   `json:"action"`
	Selectors []WebUserInteractionControlSelectorsItem `json:"selectors,omitempty"`
}

type WebUserInteractionControlSelectorsItem struct {
	Name     string `json:"name"`
	Selector string `json:"selector"`
}

type FormSubmissionControl struct {
	Action           string            `json:"action"`
	AllowLoginForms  *bool             `json:"allowLoginForms,omitempty"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty"`
}

type CustomDialogText struct {
	Title        string                        `json:"title"`
	Description  *string                       `json:"description,omitempty"`
	ExternalLink *CustomDialogTextExternalLink `json:"externalLink,omitempty"`
}

type CustomDialogTextExternalLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

type LivePageScanningControl struct {
	Action           string            `json:"action"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty"`
}

type WatermarkControl struct {
	Action   string                    `json:"action"`
	Settings *WatermarkControlSettings `json:"settings,omitempty"`
}

type WatermarkControlSettings struct {
	OpacityPercentage *int64  `json:"opacityPercentage,omitempty"`
	RotationDegrees   *string `json:"rotationDegrees,omitempty"`
	DensityLevel      *string `json:"densityLevel,omitempty"`
	LogoColor         *string `json:"logoColor,omitempty"`
	ShowCompanyLogo   *bool   `json:"showCompanyLogo,omitempty"`
	ShowTextDetails   *bool   `json:"showTextDetails,omitempty"`
	ShowQrCode        *bool   `json:"showQrCode,omitempty"`
}

type ClipboardControl struct {
	DataIn  *ClipboardControlOptions `json:"dataIn,omitempty"`
	DataOut *ClipboardControlOptions `json:"dataOut,omitempty"`
}

type ClipboardControlOptions struct {
	Active           string            `json:"active"`
	Action           *string           `json:"action,omitempty"`
	ExcludeOmnibox   *bool             `json:"excludeOmnibox,omitempty"`
	UserPrompt       *UserPrompt       `json:"userPrompt,omitempty"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty"`
}

type SanitizingContentControl struct {
	Action           string            `json:"action"`
	UserPrompt       *UserPrompt       `json:"userPrompt,omitempty"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty"`
}

type MaliciousFileProtectionControl struct {
	Action                    string            `json:"action"`
	DetectionAction           *string           `json:"detectionAction,omitempty"`
	Provider                  *string           `json:"provider,omitempty"`
	ScanConfigurationId       *string           `json:"scanConfigurationId,omitempty"`
	ScanDownloads             *bool             `json:"scanDownloads,omitempty"`
	ScanUploads               *bool             `json:"scanUploads,omitempty"`
	BlockOnScanError          *bool             `json:"blockOnScanError,omitempty"`
	BlockOversizedFiles       *bool             `json:"blockOversizedFiles,omitempty"`
	BlockUnsupportedFileTypes *bool             `json:"blockUnsupportedFileTypes,omitempty"`
	CustomDialogText          *CustomDialogText `json:"customDialogText,omitempty"`
}

type WebpageDataMaskingControl struct {
	Action                string      `json:"action"`
	MaskType              *string     `json:"maskType,omitempty"`
	VisibleCharacterCount *string     `json:"visibleCharacterCount,omitempty"`
	UserPrompt            *UserPrompt `json:"userPrompt,omitempty"`
}

type GenAIPromptControl struct {
	Action           string            `json:"action"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty"`
}

type PrintControl struct {
	Action           string            `json:"action"`
	UserPrompt       *UserPrompt       `json:"userPrompt,omitempty"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty"`
}

type FileProtectionControl struct {
	FileDownload *FileDownloadControl `json:"fileDownload,omitempty"`
	FileUpload   *FileUploadControl   `json:"fileUpload,omitempty"`
}

type FileDownloadControl struct {
	Action               string            `json:"action"`
	CloudStorageProvider *string           `json:"cloudStorageProvider,omitempty"`
	ApplyOn              *string           `json:"applyOn,omitempty"`
	FileTypeFilter       *FileTypeFilter   `json:"fileTypeFilter,omitempty"`
	FileSizeLimit        *FileSizeLimit    `json:"fileSizeLimit,omitempty"`
	FileSha256Filter     *FileSha256Filter `json:"fileSha256Filter,omitempty"`
	BeforeDownload       *BeforeFileAction `json:"beforeDownload,omitempty"`
	CustomDialogText     *CustomDialogText `json:"customDialogText,omitempty"`
}

type FileTypeFilter struct {
	Operator         string   `json:"operator"`
	PredefinedTypes  []string `json:"predefinedTypes,omitempty"`
	CustomExtensions []string `json:"customExtensions,omitempty"`
}

type FileSizeLimit struct {
	Operator string `json:"operator"`
	Value    string `json:"value"`
	Unit     string `json:"unit"`
}

type FileSha256Filter struct {
	Operator string   `json:"operator"`
	Hashes   []string `json:"hashes,omitempty"`
}

type BeforeFileAction struct {
	UserPrompt  *UserPrompt `json:"userPrompt,omitempty"`
	MfaRequired *string     `json:"mfaRequired,omitempty"`
}

type FileUploadControl struct {
	Action           string            `json:"action"`
	ApplyOn          *string           `json:"applyOn,omitempty"`
	FileTypeFilter   *FileTypeFilter   `json:"fileTypeFilter,omitempty"`
	FileSizeLimit    *FileSizeLimit    `json:"fileSizeLimit,omitempty"`
	FileSha256Filter *FileSha256Filter `json:"fileSha256Filter,omitempty"`
	BeforeUpload     *BeforeFileAction `json:"beforeUpload,omitempty"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty"`
}

type LoginControls struct {
	FormLogin    *FormLoginControl    `json:"formLogin,omitempty"`
	PasskeyLogin *PasskeyLoginControl `json:"passkeyLogin,omitempty"`
	IdpLogin     *IdpLoginControl     `json:"idpLogin,omitempty"`
	SocialLogin  *SocialLoginControl  `json:"socialLogin,omitempty"`
}

type FormLoginControl struct {
	Action                  string            `json:"action"`
	Domains                 []string          `json:"domains,omitempty"`
	UserPrompt              *UserPrompt       `json:"userPrompt,omitempty"`
	MfaRequired             *bool             `json:"mfaRequired,omitempty"`
	AccountProtection       *bool             `json:"accountProtection,omitempty"`
	SharedAccountProtection *bool             `json:"sharedAccountProtection,omitempty"`
	CustomDialogText        *CustomDialogText `json:"customDialogText,omitempty"`
}

type PasskeyLoginControl struct {
	Action           string            `json:"action"`
	MfaRequired      *bool             `json:"mfaRequired,omitempty"`
	UserPrompt       *UserPrompt       `json:"userPrompt,omitempty"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty"`
}

type IdpLoginControl struct {
	Action           string            `json:"action"`
	Providers        []string          `json:"providers,omitempty"`
	UserPrompt       *UserPrompt       `json:"userPrompt,omitempty"`
	CustomDialogText *CustomDialogText `json:"customDialogText,omitempty"`
}

type SocialLoginControl struct {
	Action               string            `json:"action"`
	Providers            []string          `json:"providers,omitempty"`
	GoogleAllowedDomains []string          `json:"googleAllowedDomains,omitempty"`
	UserPrompt           *UserPrompt       `json:"userPrompt,omitempty"`
	MfaRequired          *bool             `json:"mfaRequired,omitempty"`
	CustomDialogText     *CustomDialogText `json:"customDialogText,omitempty"`
}

type Tracking struct {
	LogLevel             string  `json:"logLevel"`
	ShouldLogQueryParams *bool   `json:"shouldLogQueryParams,omitempty"`
	EvidenceType         *string `json:"evidenceType,omitempty"`
	SessionRecording     *bool   `json:"sessionRecording,omitempty"`
	ShouldLogGenAiPrompt *bool   `json:"shouldLogGenAiPrompt,omitempty"`
	DataSnippet          *bool   `json:"dataSnippet,omitempty"`
	EvidenceStorage      *bool   `json:"evidenceStorage,omitempty"`
}
