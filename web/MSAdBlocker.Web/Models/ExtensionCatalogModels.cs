using System.Text.Json.Serialization;

namespace MSAdBlocker.Web.Models;

public sealed class RawCatalogManifest
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = "MS-AdBlocker";

    [JsonPropertyName("version")]
    public string Version { get; set; } = "1.0.0";

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    [JsonPropertyName("extensionId")]
    public string ExtensionId { get; set; } = string.Empty;

    [JsonPropertyName("geckoId")]
    public string GeckoId { get; set; } = "ms-adblocker@local";

    [JsonPropertyName("builtAtUtc")]
    public string BuiltAtUtc { get; set; } = string.Empty;

    [JsonPropertyName("totalEnabledStaticRules")]
    public int TotalEnabledStaticRules { get; set; }

    [JsonPropertyName("rulesets")]
    public List<RulesetSummary> Rulesets { get; set; } = [];

    [JsonPropertyName("browsers")]
    public List<RawBrowserEntry> Browsers { get; set; } = [];
}

public sealed class RulesetSummary
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("group")]
    public string Group { get; set; } = string.Empty;

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    [JsonPropertyName("defaultEnabled")]
    public bool DefaultEnabled { get; set; }

    [JsonPropertyName("version")]
    public string Version { get; set; } = string.Empty;

    [JsonPropertyName("networkRuleCount")]
    public int NetworkRuleCount { get; set; }

    [JsonPropertyName("cosmeticGenericCount")]
    public int CosmeticGenericCount { get; set; }

    [JsonPropertyName("cosmeticDomainCount")]
    public int CosmeticDomainCount { get; set; }

    [JsonPropertyName("scriptletsKept")]
    public int ScriptletsKept { get; set; }
}

public sealed class RawBrowserEntry
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("engine")]
    public string Engine { get; set; } = string.Empty;

    [JsonPropertyName("minVersion")]
    public string MinVersion { get; set; } = string.Empty;

    [JsonPropertyName("primary")]
    public RawArtifactEntry? Primary { get; set; }

    [JsonPropertyName("fallback")]
    public RawArtifactEntry? Fallback { get; set; }
}

public sealed class RawArtifactEntry
{
    [JsonPropertyName("format")]
    public string Format { get; set; } = string.Empty;

    [JsonPropertyName("fileName")]
    public string FileName { get; set; } = string.Empty;

    [JsonPropertyName("relativePath")]
    public string RelativePath { get; set; } = string.Empty;

    [JsonPropertyName("mimeType")]
    public string MimeType { get; set; } = string.Empty;

    [JsonPropertyName("sizeBytes")]
    public long SizeBytes { get; set; }

    [JsonPropertyName("sha256")]
    public string Sha256 { get; set; } = string.Empty;
}

public sealed record PackageArtifact(
    string Format,
    string FileName,
    string RelativeUrl,
    string DownloadRoute,
    long SizeBytes,
    string FormattedSize,
    string Sha256,
    string MimeType
);

public sealed record InstallMethod(
    string Title,
    string Badge,
    IReadOnlyList<string> Steps,
    string? CodeSnippet = null
);

public sealed record BrowserDownloadOption(
    string Id,
    string Name,
    string ShortName,
    string Engine,
    string MinVersion,
    string Tagline,
    bool SupportsUpdatesXml,
    PackageArtifact? PrimaryArtifact,
    PackageArtifact? FallbackArtifact,
    string SecurityNote,
    IReadOnlyList<InstallMethod> InstallMethods
);

public sealed record CatalogSnapshot(
    bool IsReady,
    string Name,
    string Version,
    string Description,
    string ExtensionId,
    string GeckoId,
    string BuiltAtUtc,
    int TotalEnabledStaticRules,
    int TotalCosmeticRules,
    int TotalScriptlets,
    IReadOnlyList<RulesetSummary> Rulesets,
    IReadOnlyList<BrowserDownloadOption> Browsers
);

public sealed record LandingPageViewModel(
    CatalogSnapshot Catalog,
    string DetectedBrowserId,
    string DetectedBrowserName,
    BrowserDownloadOption? RecommendedBrowser,
    string ServerBaseUrl,
    string UpdatesXmlUrl
);
