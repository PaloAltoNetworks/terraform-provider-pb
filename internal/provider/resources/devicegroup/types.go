// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

// Shapes follow cloud-apps' ogen AttributeObject, which GET and POST/PUT share; pointers are the optional fields.

// Body is the POST/PUT payload. Both endpoints take the same shape.
type Body struct {
	Name       string      `json:"name" tfsdk:"name"`
	Platform   string      `json:"platform" tfsdk:"platform"`
	Attributes *Attributes `json:"attributes,omitempty" tfsdk:"attributes"`
}

// Response is the GET body. Devices is reported by browsers and appears only in the data source.
type Response struct {
	Id         string      `json:"id" tfsdk:"id"`
	Name       string      `json:"name" tfsdk:"name"`
	Platform   string      `json:"platform" tfsdk:"platform"`
	CreatedBy  string      `json:"createdBy" tfsdk:"created_by"`
	UpdatedBy  string      `json:"updatedBy" tfsdk:"updated_by"`
	CreatedAt  string      `json:"createdAt" tfsdk:"created_at"`
	UpdatedAt  string      `json:"updatedAt" tfsdk:"updated_at"`
	Attributes *Attributes `json:"attributes" tfsdk:"attributes"`
	Devices    []string    `json:"devices" tfsdk:"devices"`
}

// Attributes holds the posture checks. GET returns only the checks stored enabled.
type Attributes struct {
	ScreenLock                *Toggle                    `json:"screenLock,omitempty" tfsdk:"screen_lock"`
	EndpointProtection        *EndpointProtection        `json:"endpointProtection,omitempty" tfsdk:"endpoint_protection"`
	Firewall                  *VendorCheck               `json:"firewall,omitempty" tfsdk:"firewall"`
	DiskEncryption            *VendorCheck               `json:"diskEncryption,omitempty" tfsdk:"disk_encryption"`
	OsVersion                 *OsVersion                 `json:"osVersion,omitempty" tfsdk:"os_version"`
	SerialNumber              *SerialNumber              `json:"serialNumber,omitempty" tfsdk:"serial_number"`
	ClientCertificate         *ClientCertificate         `json:"clientCertificate,omitempty" tfsdk:"client_certificate"`
	DeviceType                *DeviceType                `json:"deviceType,omitempty" tfsdk:"device_type"`
	CsZtaScore                *CsZtaScore                `json:"csZtaScore,omitempty" tfsdk:"cs_zta_score"`
	MobileRootJailBreakStatus *MobileToggle              `json:"mobileRootJailBreakStatus,omitempty" tfsdk:"mobile_root_jail_break_status"`
	MobileScreenLock          *MobileToggle              `json:"mobileScreenLock,omitempty" tfsdk:"mobile_screen_lock"`
	MobileDeviceManufacturers *MobileDeviceManufacturers `json:"mobileDeviceManufacturers,omitempty" tfsdk:"mobile_device_manufacturers"`
	MobileOsVersion           *MobileOsVersion           `json:"mobileOsVersion,omitempty" tfsdk:"mobile_os_version"`
	MobileDeviceType          *MobileDeviceType          `json:"mobileDeviceType,omitempty" tfsdk:"mobile_device_type"`
	MobileDeviceManagement    *MobileDeviceManagement    `json:"mobileDeviceManagement,omitempty" tfsdk:"mobile_device_management"`
	OsPassword                *OsPassword                `json:"osPassword,omitempty" tfsdk:"os_password"`
	NormalOSBootMode          *Toggle                    `json:"normalOSBootMode,omitempty" tfsdk:"normal_osboot_mode"`
	PrivilegedProcess         *Toggle                    `json:"privilegedProcess,omitempty" tfsdk:"privileged_process"`
	DeviceManufacturer        *DeviceManufacturer        `json:"deviceManufacturer,omitempty" tfsdk:"device_manufacturer"`
	DeviceManagement          *DeviceManagement          `json:"deviceManagement,omitempty" tfsdk:"device_management"`
	SystemIntegrity           *Toggle                    `json:"systemIntegrity,omitempty" tfsdk:"system_integrity"`
	BrowserBrand              *BrowserBrand              `json:"browserBrand,omitempty" tfsdk:"browser_brand"`
	RemoteConnection          *Toggle                    `json:"remoteConnection,omitempty" tfsdk:"remote_connection"`
	Registry                  *Registry                  `json:"registry,omitempty" tfsdk:"registry"`
	LocationServices          *Toggle                    `json:"locationServices,omitempty" tfsdk:"location_services"`
	RunningProcesses          *RunningProcesses          `json:"runningProcesses,omitempty" tfsdk:"running_processes"`
	FileExistence             *FileExistence             `json:"fileExistence,omitempty" tfsdk:"file_existence"`
	BrowserEol                *Toggle                    `json:"browserEol,omitempty" tfsdk:"browser_eol"`
}

// Toggle is a desktop check with no settings beyond being on and negated.
type Toggle struct {
	Negate  *bool `json:"negate,omitempty" tfsdk:"negate"`
	Enabled bool  `json:"enabled" tfsdk:"enabled"`
}

// MobileToggle is a mobile check with no settings. Mobile checks have no negate.
type MobileToggle struct {
	Enabled bool `json:"enabled" tfsdk:"enabled"`
}

type EndpointProtection struct {
	Negate               *bool                 `json:"negate,omitempty" tfsdk:"negate"`
	Enabled              bool                  `json:"enabled" tfsdk:"enabled"`
	SelectedVendors      []string              `json:"selectedVendors,omitempty" tfsdk:"selected_vendors"`
	LastDefinitionUpdate *LastDefinitionUpdate `json:"lastDefinitionUpdate,omitempty" tfsdk:"last_definition_update"`
}

type LastDefinitionUpdate struct {
	Enabled   bool   `json:"enabled" tfsdk:"enabled"`
	Timeframe string `json:"timeframe" tfsdk:"timeframe"`
}

// VendorCheck is firewall and disk_encryption, which share a shape.
type VendorCheck struct {
	Negate          *bool    `json:"negate,omitempty" tfsdk:"negate"`
	Enabled         bool     `json:"enabled" tfsdk:"enabled"`
	AnyVendor       *bool    `json:"anyVendor,omitempty" tfsdk:"any_vendor"`
	SpecificVendors []string `json:"specificVendors,omitempty" tfsdk:"specific_vendors"`
}

type OsVersion struct {
	Negate  *bool            `json:"negate,omitempty" tfsdk:"negate"`
	Enabled bool             `json:"enabled" tfsdk:"enabled"`
	Windows *WindowsVersions `json:"windows,omitempty" tfsdk:"windows"`
	MacOS   *MacOSVersions   `json:"macOS,omitempty" tfsdk:"mac_os"`
	Linux   *LinuxVersions   `json:"linux,omitempty" tfsdk:"linux"`
}

type WindowsVersions struct {
	Any      *bool            `json:"any,omitempty" tfsdk:"any"`
	Versions []WindowsVersion `json:"versions,omitempty" tfsdk:"versions"`
}

type WindowsVersion struct {
	Enabled        bool     `json:"enabled" tfsdk:"enabled"`
	Major          string   `json:"major" tfsdk:"major"`
	MinBuildNumber *string  `json:"minBuildNumber,omitempty" tfsdk:"min_build_number"`
	Editions       []string `json:"editions,omitempty" tfsdk:"editions"`
}

type MacOSVersions struct {
	Any      *bool          `json:"any,omitempty" tfsdk:"any"`
	Versions []MacOSVersion `json:"versions,omitempty" tfsdk:"versions"`
}

type MacOSVersion struct {
	Enabled         bool    `json:"enabled" tfsdk:"enabled"`
	Major           string  `json:"major" tfsdk:"major"`
	MinMinorVersion *string `json:"minMinorVersion,omitempty" tfsdk:"min_minor_version"`
}

type LinuxVersions struct {
	Any      *bool          `json:"any,omitempty" tfsdk:"any"`
	Versions []LinuxVersion `json:"versions,omitempty" tfsdk:"versions"`
}

type LinuxVersion struct {
	Enabled    bool    `json:"enabled" tfsdk:"enabled"`
	Distro     *string `json:"distro,omitempty" tfsdk:"distro"`
	MinVersion *string `json:"minVersion,omitempty" tfsdk:"min_version"`
}

type SerialNumber struct {
	Negate  *bool    `json:"negate,omitempty" tfsdk:"negate"`
	Enabled bool     `json:"enabled" tfsdk:"enabled"`
	Serials []string `json:"serials,omitempty" tfsdk:"serials"`
}

type ClientCertificate struct {
	Negate             *bool               `json:"negate,omitempty" tfsdk:"negate"`
	Enabled            bool                `json:"enabled" tfsdk:"enabled"`
	IssuerCertificates []IssuerCertificate `json:"issuerCertificates,omitempty" tfsdk:"issuer_certificates"`
}

type IssuerCertificate struct {
	DN           DistinguishedName `json:"DN" tfsdk:"dn"`
	SerialNumber string            `json:"serialNumber" tfsdk:"serial_number"`
	Raw          string            `json:"raw" tfsdk:"raw"`
}

type DistinguishedName struct {
	CN *string `json:"CN,omitempty" tfsdk:"cn"`
	O  *string `json:"O,omitempty" tfsdk:"o"`
	OU *string `json:"OU,omitempty" tfsdk:"ou"`
	L  *string `json:"L,omitempty" tfsdk:"l"`
}

type DeviceType struct {
	Negate  *bool    `json:"negate,omitempty" tfsdk:"negate"`
	Enabled bool     `json:"enabled" tfsdk:"enabled"`
	Types   []string `json:"types,omitempty" tfsdk:"types"`
}

type CsZtaScore struct {
	Negate          *bool            `json:"negate,omitempty" tfsdk:"negate"`
	Enabled         bool             `json:"enabled" tfsdk:"enabled"`
	BasicScore      *string          `json:"basicScore,omitempty" tfsdk:"basic_score"`
	OverallScore    *ScoreRange      `json:"overallScore,omitempty" tfsdk:"overall_score"`
	BreakdownScores *BreakdownScores `json:"breakdownScores,omitempty" tfsdk:"breakdown_scores"`
	CustomerIds     []string         `json:"customerIds,omitempty" tfsdk:"customer_ids"`
}

type ScoreRange struct {
	Min int64 `json:"min" tfsdk:"min"`
	Max int64 `json:"max" tfsdk:"max"`
}

type BreakdownScores struct {
	OsScore     ScoreRange `json:"osScore" tfsdk:"os_score"`
	SensorScore ScoreRange `json:"sensorScore" tfsdk:"sensor_score"`
}

type MobileDeviceManufacturers struct {
	Enabled bool     `json:"enabled" tfsdk:"enabled"`
	Vendors []string `json:"vendors,omitempty" tfsdk:"vendors"`
}

type MobileOsVersion struct {
	Enabled bool      `json:"enabled" tfsdk:"enabled"`
	Ios     *MobileOs `json:"ios,omitempty" tfsdk:"ios"`
	Android *MobileOs `json:"android,omitempty" tfsdk:"android"`
}

// MobileOs has no omitempty: both fields are required by the API.
type MobileOs struct {
	Any bool            `json:"any" tfsdk:"any"`
	Os  []MobileOsEntry `json:"os" tfsdk:"os"`
}

type MobileOsEntry struct {
	Enabled          bool    `json:"enabled" tfsdk:"enabled"`
	Version          string  `json:"version" tfsdk:"version"`
	MinSecurityPatch *string `json:"minSecurityPatch,omitempty" tfsdk:"min_security_patch"`
	Latest           *bool   `json:"latest,omitempty" tfsdk:"latest"`
}

type MobileDeviceType struct {
	Enabled bool     `json:"enabled" tfsdk:"enabled"`
	Types   []string `json:"types,omitempty" tfsdk:"types"`
}

type MobileDeviceManagement struct {
	Enabled bool                     `json:"enabled" tfsdk:"enabled"`
	Systems []MobileManagementSystem `json:"systems,omitempty" tfsdk:"systems"`
}

type MobileManagementSystem struct {
	Name               string  `json:"name" tfsdk:"name"`
	ConfigurationValue *string `json:"configurationValue,omitempty" tfsdk:"configuration_value"`
}

type OsPassword struct {
	Negate     *bool       `json:"negate,omitempty" tfsdk:"negate"`
	Enabled    bool        `json:"enabled" tfsdk:"enabled"`
	Complexity *Complexity `json:"complexity,omitempty" tfsdk:"complexity"`
	MaxAge     *int64      `json:"maxAge,omitempty" tfsdk:"max_age"`
	MinLength  *int64      `json:"minLength,omitempty" tfsdk:"min_length"`
}

type Complexity struct {
	Enabled bool `json:"enabled" tfsdk:"enabled"`
}

type DeviceManufacturer struct {
	Negate          *bool                `json:"negate,omitempty" tfsdk:"negate"`
	Enabled         bool                 `json:"enabled" tfsdk:"enabled"`
	SelectedVendors []ManufacturerVendor `json:"selectedVendors,omitempty" tfsdk:"selected_vendors"`
}

type ManufacturerVendor struct {
	Manufacturer string   `json:"manufacturer" tfsdk:"manufacturer"`
	Models       []string `json:"models,omitempty" tfsdk:"models"`
}

type DeviceManagement struct {
	Negate  *bool              `json:"negate,omitempty" tfsdk:"negate"`
	Enabled bool               `json:"enabled" tfsdk:"enabled"`
	Systems []ManagementSystem `json:"systems,omitempty" tfsdk:"systems"`
}

type ManagementSystem struct {
	Name    string   `json:"name" tfsdk:"name"`
	Domains []string `json:"domains,omitempty" tfsdk:"domains"`
}

type BrowserBrand struct {
	Negate  *bool   `json:"negate,omitempty" tfsdk:"negate"`
	Enabled bool    `json:"enabled" tfsdk:"enabled"`
	Brands  []Brand `json:"brands,omitempty" tfsdk:"brands"`
}

type Brand struct {
	Brand      string  `json:"brand" tfsdk:"brand"`
	MinVersion *string `json:"minVersion,omitempty" tfsdk:"min_version"`
}

type Registry struct {
	Negate  *bool    `json:"negate,omitempty" tfsdk:"negate"`
	Enabled bool     `json:"enabled" tfsdk:"enabled"`
	RegKeys []RegKey `json:"regKeys,omitempty" tfsdk:"reg_keys"`
}

type RegKey struct {
	Path   string     `json:"path" tfsdk:"path"`
	Values []RegValue `json:"values,omitempty" tfsdk:"values"`
}

type RegValue struct {
	Name string  `json:"name" tfsdk:"name"`
	Data *string `json:"data,omitempty" tfsdk:"data"`
	Type *string `json:"type,omitempty" tfsdk:"type"`
}

type RunningProcesses struct {
	Negate  *bool          `json:"negate,omitempty" tfsdk:"negate"`
	Enabled bool           `json:"enabled" tfsdk:"enabled"`
	Win     []WinProcess   `json:"win,omitempty" tfsdk:"win"`
	MacOS   []MacOSProcess `json:"macOS,omitempty" tfsdk:"mac_os"`
}

type WinProcess struct {
	Name                  string  `json:"name" tfsdk:"name"`
	CertificateThumbprint *string `json:"certificateThumbprint,omitempty" tfsdk:"certificate_thumbprint"`
}

type MacOSProcess struct {
	Name           string  `json:"name" tfsdk:"name"`
	TeamIdentifier *string `json:"teamIdentifier,omitempty" tfsdk:"team_identifier"`
}

type FileExistence struct {
	Negate  *bool       `json:"negate,omitempty" tfsdk:"negate"`
	Enabled bool        `json:"enabled" tfsdk:"enabled"`
	Win     []WinFile   `json:"win,omitempty" tfsdk:"win"`
	MacOS   []MacOSFile `json:"macOS,omitempty" tfsdk:"mac_os"`
}

type WinFile struct {
	Path                  string  `json:"path" tfsdk:"path"`
	CertificateThumbprint *string `json:"certificateThumbprint,omitempty" tfsdk:"certificate_thumbprint"`
}

type MacOSFile struct {
	Path           string  `json:"path" tfsdk:"path"`
	TeamIdentifier *string `json:"teamIdentifier,omitempty" tfsdk:"team_identifier"`
}

// listPage is one page of GET /v1/device-groups, read only to look a group up by name. pageInfo sits beside data, so it is decoded with json.Unmarshal rather than client.Decode, which unwraps data.
type listPage struct {
	Data     []listedGroup `json:"data"`
	PageInfo pageInfo      `json:"pageInfo"`
}

type listedGroup struct {
	Id   string `json:"id"`
	Name string `json:"name"`
}

type pageInfo struct {
	HasNextPage bool    `json:"hasNextPage"`
	Cursor      *string `json:"cursor"`
}
