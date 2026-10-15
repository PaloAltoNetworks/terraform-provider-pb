// Copyright (c) Palo Alto Networks, Inc.
// SPDX-License-Identifier: MPL-2.0

package devicegroup

// GET responses captured verbatim from staging on 2026-10-15, only pretty-printed.

const recordedDesktopResponse = `{
  "id": "0DG01M4ZT5ZRDENZJ1F8SJAX5JPGM",
  "name": "tw54735-probe-8811de73-capture",
  "platform": "Desktop Browser",
  "createdBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "updatedBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "createdAt": "2026-10-15T12:56:49Z",
  "updatedAt": "2026-10-15T12:56:49Z",
  "attributes": {
    "screenLock": {
      "negate": false,
      "enabled": true
    },
    "endpointProtection": {
      "negate": false,
      "enabled": true,
      "selectedVendors": [
        "360.CN"
      ],
      "lastDefinitionUpdate": {
        "enabled": true,
        "timeframe": "1 week"
      }
    },
    "firewall": {
      "negate": false,
      "enabled": true,
      "anyVendor": false,
      "specificVendors": [
        "Agnitum Ltd."
      ]
    },
    "diskEncryption": {
      "negate": false,
      "enabled": true,
      "anyVendor": true
    },
    "osVersion": {
      "negate": false,
      "enabled": true,
      "windows": {
        "any": false,
        "versions": [
          {
            "enabled": true,
            "major": "10",
            "minBuildNumber": "19045",
            "editions": []
          }
        ]
      },
      "macOS": {
        "any": true,
        "versions": [
          {
            "enabled": true,
            "major": "14",
            "minMinorVersion": "2"
          }
        ]
      },
      "linux": {
        "any": false,
        "versions": [
          {
            "enabled": true,
            "distro": "Ubuntu",
            "minVersion": "22.04"
          }
        ]
      }
    },
    "serialNumber": {
      "negate": false,
      "enabled": true,
      "serials": [
        "SN-PROBE-B",
        "SN-PROBE-A"
      ]
    },
    "clientCertificate": {
      "negate": false,
      "enabled": true,
      "issuerCertificates": [
        {
          "DN": {
            "CN": "Probe CA"
          },
          "serialNumber": "01",
          "raw": "probe"
        }
      ]
    },
    "deviceType": {
      "negate": false,
      "enabled": true,
      "types": [
        "laptop",
        "desktop"
      ]
    },
    "csZtaScore": {
      "negate": false,
      "enabled": true,
      "overallScore": {
        "min": 10,
        "max": 90
      },
      "customerIds": [
        "c1"
      ]
    },
    "osPassword": {
      "negate": false,
      "enabled": true,
      "complexity": {
        "enabled": true
      },
      "maxAge": 90,
      "minLength": 8
    },
    "normalOSBootMode": {
      "negate": false,
      "enabled": true
    },
    "privilegedProcess": {
      "negate": true,
      "enabled": true
    },
    "deviceManufacturer": {
      "negate": false,
      "enabled": true,
      "selectedVendors": [
        {
          "manufacturer": "Dell",
          "models": []
        },
        {
          "manufacturer": "Apple",
          "models": [
            "MacBook Pro"
          ]
        }
      ]
    },
    "deviceManagement": {
      "negate": false,
      "enabled": true,
      "systems": [
        {
          "name": "Jamf"
        },
        {
          "name": "Azure AD",
          "domains": [
            "example.com"
          ]
        }
      ]
    },
    "systemIntegrity": {
      "negate": true,
      "enabled": true
    },
    "browserBrand": {
      "negate": false,
      "enabled": true,
      "brands": [
        {
          "brand": "Chrome",
          "minVersion": "120"
        },
        {
          "brand": "Edge"
        }
      ]
    },
    "remoteConnection": {
      "negate": false,
      "enabled": true
    },
    "registry": {
      "negate": false,
      "enabled": true,
      "regKeys": [
        {
          "path": "HKEY_CURRENT_USER\\Software\\Probe",
          "values": []
        },
        {
          "path": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Probe",
          "values": [
            {
              "name": "v",
              "data": "1",
              "type": "DWORD"
            }
          ]
        }
      ]
    },
    "locationServices": {
      "negate": false,
      "enabled": true
    },
    "runningProcesses": {
      "negate": false,
      "enabled": true,
      "win": [
        {
          "name": "probe.exe"
        }
      ],
      "macOS": [
        {
          "name": "probe",
          "teamIdentifier": "ABCDE12345"
        }
      ]
    },
    "fileExistence": {
      "negate": false,
      "enabled": true,
      "win": [
        {
          "path": "C:\\probe.txt",
          "certificateThumbprint": "aa"
        }
      ],
      "macOS": [
        {
          "path": "/tmp/probe"
        }
      ]
    },
    "browserEol": {
      "negate": false,
      "enabled": true
    }
  },
  "devices": []
}
`

const recordedMobileResponse = `{
  "id": "0DG01M4ZT635FHACDMH961XG51TY5",
  "name": "tw54735-probe-fb47dd08-capture",
  "platform": "Mobile Browser",
  "createdBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "updatedBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "createdAt": "2026-10-15T12:56:52Z",
  "updatedAt": "2026-10-15T12:56:52Z",
  "attributes": {
    "mobileRootJailBreakStatus": {
      "enabled": true
    },
    "mobileScreenLock": {
      "enabled": true
    },
    "mobileDeviceManufacturers": {
      "enabled": true,
      "vendors": [
        "Samsung",
        "Google"
      ]
    },
    "mobileOsVersion": {
      "enabled": true,
      "ios": {
        "any": false,
        "os": [
          {
            "enabled": true,
            "version": "17",
            "latest": true
          }
        ]
      },
      "android": {
        "any": false,
        "os": [
          {
            "enabled": true,
            "version": "14",
            "minSecurityPatch": "2024-01-01",
            "latest": true
          }
        ]
      }
    },
    "mobileDeviceType": {
      "enabled": true,
      "types": [
        "tablet"
      ]
    },
    "mobileDeviceManagement": {
      "enabled": true,
      "systems": [
        {
          "name": "Other",
          "configurationValue": "cfg"
        }
      ]
    },
    "deviceManufacturer": {
      "negate": false,
      "enabled": true,
      "selectedVendors": [
        {
          "manufacturer": "Dell",
          "models": []
        },
        {
          "manufacturer": "Apple",
          "models": [
            "MacBook Pro"
          ]
        }
      ]
    }
  },
  "devices": []
}
`

const recordedDesktopExtraResponse = `{
  "id": "0DG01M4ZTDM3SMC2KHZR62D5KA3BN",
  "name": "tw54735-probe-8fd5eecc-capture",
  "platform": "Desktop Browser",
  "createdBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "updatedBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "createdAt": "2026-10-15T13:00:59Z",
  "updatedAt": "2026-10-15T13:00:59Z",
  "attributes": {
    "diskEncryption": {
      "negate": false,
      "enabled": true,
      "anyVendor": false,
      "specificVendors": [
        "2BrightSparks Pte Ltd"
      ]
    },
    "osVersion": {
      "negate": false,
      "enabled": true,
      "windows": {
        "any": false,
        "versions": [
          {
            "enabled": true,
            "major": "11",
            "editions": [
              "Pro",
              "Enterprise"
            ]
          }
        ]
      }
    },
    "clientCertificate": {
      "negate": false,
      "enabled": true,
      "issuerCertificates": [
        {
          "DN": {
            "CN": "Probe CA",
            "O": "Probe Org",
            "OU": "Probe Unit",
            "L": "Probe City"
          },
          "serialNumber": "02",
          "raw": "probe2"
        }
      ]
    },
    "csZtaScore": {
      "negate": false,
      "enabled": true,
      "breakdownScores": {
        "osScore": {
          "min": 1,
          "max": 50
        },
        "sensorScore": {
          "min": 2,
          "max": 60
        }
      }
    },
    "runningProcesses": {
      "negate": false,
      "enabled": true,
      "win": [
        {
          "name": "probe.exe",
          "certificateThumbprint": "bb"
        }
      ]
    },
    "fileExistence": {
      "negate": false,
      "enabled": true,
      "macOS": [
        {
          "path": "/tmp/probe",
          "teamIdentifier": "ABCDE12345"
        }
      ]
    }
  },
  "devices": []
}
`

const recordedDesktopBasicResponse = `{
  "id": "0DG01M4ZTDR64KC22VA4YK77B86T8",
  "name": "tw54735-probe-d549fde7-capture",
  "platform": "Desktop Browser",
  "createdBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "updatedBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "createdAt": "2026-10-15T13:01:03Z",
  "updatedAt": "2026-10-15T13:01:03Z",
  "attributes": {
    "csZtaScore": {
      "negate": false,
      "enabled": true,
      "basicScore": "Medium"
    }
  },
  "devices": []
}
`

const recordedMobileExtraResponse = `{
  "id": "0DG01M4ZTESQ5JZEFEF82ZJVC4644",
  "name": "tw54735-probe-e4bc5f8c-capture",
  "platform": "Mobile Browser",
  "createdBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "updatedBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "createdAt": "2026-10-15T13:01:37Z",
  "updatedAt": "2026-10-15T13:01:37Z",
  "attributes": {
    "mobileOsVersion": {
      "enabled": true,
      "ios": {
        "any": false,
        "os": [
          {
            "enabled": true,
            "version": "17",
            "minSecurityPatch": "2024-02-01",
            "latest": true
          }
        ]
      }
    }
  },
  "devices": []
}
`

const recordedMinimalResponse = `{
  "id": "0DG01M4ZTPBKK8RH35473ARM057EZ",
  "name": "tw54735-probe-7443c3b1-capture",
  "platform": "Desktop Browser",
  "createdBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "updatedBy": "0UR01KT6APX85XTXD7P05AMRN1W84",
  "createdAt": "2026-10-15T13:05:45Z",
  "updatedAt": "2026-10-15T13:05:45Z",
  "attributes": {},
  "devices": []
}
`
