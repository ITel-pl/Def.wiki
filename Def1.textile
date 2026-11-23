// Vulnerabilities OpenSSL na urządzeniach z danym tagiem + ścieżki na dysku
let TagName = "NazwaTwojegoTaga";
let TaggedDevices = DeviceInfo
    | where Timestamp > ago(14d)
    | summarize arg_max(Timestamp, *) by DeviceId
    | where DeviceManualTags has TagName
        or DeviceDynamicTags has TagName
        or RegistryDeviceTag has TagName
    | project DeviceId;
let OpenSSLPaths = DeviceTvmSoftwareEvidenceBeta
    | where SoftwareName contains "openssl"
    | project DeviceId, SoftwareVendor, SoftwareName, SoftwareVersion, DiskPaths;
DeviceTvmSoftwareVulnerabilities
| where DeviceId in (TaggedDevices)
| where SoftwareName contains "openssl"
| join kind=leftouter OpenSSLPaths
    on DeviceId, SoftwareVendor, SoftwareName, SoftwareVersion
| mv-expand DiskPath = DiskPaths to typeof(string)
| project DeviceName, OSPlatform, SoftwareVendor, SoftwareName, SoftwareVersion,
          CveId, VulnerabilitySeverityLevel, CvssScore, IsExploitAvailable,
          RecommendedSecurityUpdate, DiskPath
| order by VulnerabilitySeverityLevel asc, CvssScore desc, DeviceName asc