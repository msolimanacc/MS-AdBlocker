using System.Text.Json;
using MSAdBlocker.Web.Models;

namespace MSAdBlocker.Web.Services;

public sealed class ExtensionCatalogService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private static readonly string[] BrowserOrder = ["chrome", "edge", "firefox", "brave", "opera", "safari"];

    private readonly string _dlRoot;
    private readonly string _catalogPath;
    private readonly object _sync = new();

    private DateTime _cachedWriteUtc = DateTime.MinValue;
    private CatalogSnapshot? _cachedSnapshot;

    public ExtensionCatalogService(IWebHostEnvironment env)
    {
        _dlRoot = Path.GetFullPath(Path.Combine(env.WebRootPath, "dl"));
        _catalogPath = Path.Combine(_dlRoot, "catalog.json");
    }

    public CatalogSnapshot GetCatalog()
    {
        lock (_sync)
        {
            if (!File.Exists(_catalogPath))
            {
                return BuildEmptySnapshot();
            }

            var lastWrite = File.GetLastWriteTimeUtc(_catalogPath);
            if (_cachedSnapshot is not null && lastWrite == _cachedWriteUtc)
            {
                return _cachedSnapshot;
            }

            try
            {
                var json = File.ReadAllText(_catalogPath);
                var raw = JsonSerializer.Deserialize<RawCatalogManifest>(json, JsonOptions);
                if (raw is null)
                {
                    return BuildEmptySnapshot();
                }

                _cachedSnapshot = BuildSnapshot(raw);
                _cachedWriteUtc = lastWrite;
                return _cachedSnapshot;
            }
            catch
            {
                return BuildEmptySnapshot();
            }
        }
    }

    public (string Id, string Name) DetectBrowser(string? userAgent)
    {
        var ua = userAgent ?? string.Empty;
        if (ua.Contains("Edg/", StringComparison.OrdinalIgnoreCase))
            return ("edge", "Microsoft Edge");
        if (ua.Contains("OPR/", StringComparison.OrdinalIgnoreCase) || ua.Contains("Opera", StringComparison.OrdinalIgnoreCase))
            return ("opera", "Opera");
        if (ua.Contains("Brave", StringComparison.OrdinalIgnoreCase))
            return ("brave", "Brave");
        if (ua.Contains("Firefox/", StringComparison.OrdinalIgnoreCase))
            return ("firefox", "Mozilla Firefox");
        if (ua.Contains("Chrome/", StringComparison.OrdinalIgnoreCase) || ua.Contains("Chromium/", StringComparison.OrdinalIgnoreCase))
            return ("chrome", "Google Chrome");
        if (ua.Contains("Safari/", StringComparison.OrdinalIgnoreCase))
            return ("safari", "Apple Safari");
        return ("chrome", "Google Chrome");
    }

    public (string FullPath, PackageArtifact Artifact)? ResolveArtifactPath(string browserId, string format)
    {
        if (string.IsNullOrWhiteSpace(browserId) || string.IsNullOrWhiteSpace(format))
            return null;

        var normalizedBrowser = browserId.Trim().ToLowerInvariant();
        var normalizedFormat = format.Trim().ToLowerInvariant();
        if (!BrowserOrder.Contains(normalizedBrowser))
            return null;

        var catalog = GetCatalog();
        var browser = catalog.Browsers.FirstOrDefault(b => b.Id == normalizedBrowser);
        if (browser is null)
            return null;

        PackageArtifact? artifact = null;
        if (browser.PrimaryArtifact?.Format.Equals(normalizedFormat, StringComparison.OrdinalIgnoreCase) == true)
        {
            artifact = browser.PrimaryArtifact;
        }
        else if (browser.FallbackArtifact?.Format.Equals(normalizedFormat, StringComparison.OrdinalIgnoreCase) == true)
        {
            artifact = browser.FallbackArtifact;
        }

        if (artifact is null)
            return null;

        // Strip leading "/" and optional "dl/" prefix, then verify strictly inside _dlRoot
        var relative = artifact.RelativeUrl.TrimStart('/');
        if (relative.StartsWith("dl/", StringComparison.OrdinalIgnoreCase))
        {
            relative = relative[3..];
        }

        var fullPath = Path.GetFullPath(Path.Combine(_dlRoot, relative.Replace('/', Path.DirectorySeparatorChar)));
        var rootWithSep = _dlRoot.EndsWith(Path.DirectorySeparatorChar)
            ? _dlRoot
            : _dlRoot + Path.DirectorySeparatorChar;

        if (!fullPath.StartsWith(rootWithSep, StringComparison.Ordinal) || !File.Exists(fullPath))
            return null;

        return (fullPath, artifact);
    }

    private static CatalogSnapshot BuildEmptySnapshot() =>
        new(
            IsReady: false,
            Name: "MS-AdBlocker",
            Version: "1.0.0",
            Description: "Blocks banner ads, popups, video ads, trackers, and cookie annoyances across all websites.",
            ExtensionId: string.Empty,
            GeckoId: "ms-adblocker@local",
            BuiltAtUtc: string.Empty,
            TotalEnabledStaticRules: 0,
            TotalCosmeticRules: 0,
            TotalScriptlets: 0,
            Rulesets: [],
            Browsers: []
        );

    private static CatalogSnapshot BuildSnapshot(RawCatalogManifest raw)
    {
        var rawById = raw.Browsers.ToDictionary(b => b.Id.ToLowerInvariant(), b => b);
        var browsers = new List<BrowserDownloadOption>();

        foreach (var id in BrowserOrder)
        {
            if (!rawById.TryGetValue(id, out var entry))
                continue;

            var primary = MapArtifact(id, entry.Primary);
            var fallback = MapArtifact(id, entry.Fallback);
            browsers.Add(CreateBrowserOption(id, entry, primary, fallback));
        }

        var totalCosmetic = raw.Rulesets.Sum(r => r.CosmeticGenericCount + r.CosmeticDomainCount);
        var totalScriptlets = raw.Rulesets.Sum(r => r.ScriptletsKept);

        return new CatalogSnapshot(
            IsReady: true,
            Name: raw.Name,
            Version: raw.Version,
            Description: raw.Description,
            ExtensionId: raw.ExtensionId,
            GeckoId: raw.GeckoId,
            BuiltAtUtc: raw.BuiltAtUtc,
            TotalEnabledStaticRules: raw.TotalEnabledStaticRules,
            TotalCosmeticRules: totalCosmetic,
            TotalScriptlets: totalScriptlets,
            Rulesets: raw.Rulesets,
            Browsers: browsers
        );
    }

    private static PackageArtifact? MapArtifact(string browserId, RawArtifactEntry? raw)
    {
        if (raw is null || string.IsNullOrWhiteSpace(raw.FileName))
            return null;

        var rel = raw.RelativePath.TrimStart('/');
        var relUrl = "/" + rel;
        var downloadRoute = $"/download/{browserId}/{raw.Format.ToLowerInvariant()}";
        return new PackageArtifact(
            Format: raw.Format.ToLowerInvariant(),
            FileName: raw.FileName,
            RelativeUrl: relUrl,
            DownloadRoute: downloadRoute,
            SizeBytes: raw.SizeBytes,
            FormattedSize: FormatBytes(raw.SizeBytes),
            Sha256: raw.Sha256,
            MimeType: string.IsNullOrWhiteSpace(raw.MimeType) ? "application/octet-stream" : raw.MimeType
        );
    }

    private static BrowserDownloadOption CreateBrowserOption(
        string id,
        RawBrowserEntry entry,
        PackageArtifact? primary,
        PackageArtifact? fallback
    )
    {
        return id switch
        {
            "chrome" => new BrowserDownloadOption(
                Id: id,
                Name: entry.Name,
                ShortName: "Chrome",
                Engine: entry.Engine,
                MinVersion: entry.MinVersion,
                Tagline: "Signed CRX3 package for Enterprise & Linux Chromium, plus instant unpacked ZIP.",
                SupportsUpdatesXml: true,
                PrimaryArtifact: primary,
                FallbackArtifact: fallback,
                SecurityNote: "Consumer Windows/macOS builds of Chrome block off-store .crx drag-and-drop installs. Use the ZIP package with Developer Mode for immediate local install, or deploy the .crx via Enterprise policy with /dl/updates.xml.",
                InstallMethods:
                [
                    new InstallMethod(
                        "Developer Mode (Works on Windows, macOS & Linux)",
                        "Recommended",
                        [
                            "Download the Chrome ZIP package and extract it to a permanent folder.",
                            "Open chrome://extensions in a new tab.",
                            "Toggle Developer mode ON in the top-right corner.",
                            "Click Load unpacked and select the extracted folder containing manifest.json.",
                            "Pin the MS-AdBlocker shield icon from the puzzle menu."
                        ]
                    ),
                    new InstallMethod(
                        "CRX3 Package (Linux Chromium / Enterprise Policy)",
                        "Packaged",
                        [
                            "Download ms-adblocker-chrome.crx.",
                            "On managed devices, host /dl/updates.xml and add the Extension ID to ExtensionInstallForcelist.",
                            "On Linux Chromium builds that allow local CRX, open chrome://extensions with Developer mode ON and drag the .crx onto the page."
                        ]
                    )
                ]
            ),
            "edge" => new BrowserDownloadOption(
                Id: id,
                Name: entry.Name,
                ShortName: "Edge",
                Engine: entry.Engine,
                MinVersion: entry.MinVersion,
                Tagline: "Full MV3 compatibility with native Edge DNR rules and Stealth Mode.",
                SupportsUpdatesXml: true,
                PrimaryArtifact: primary,
                FallbackArtifact: fallback,
                SecurityNote: "Consumer Microsoft Edge blocks unverified off-store .crx installs. Use Load unpacked with the ZIP package for immediate setup, or deploy the .crx through Edge Enterprise policies.",
                InstallMethods:
                [
                    new InstallMethod(
                        "Developer Mode (Immediate Local Install)",
                        "Recommended",
                        [
                            "Download the Edge ZIP package and extract it to a permanent folder.",
                            "Open edge://extensions in Microsoft Edge.",
                            "Enable Developer mode in the left sidebar.",
                            "Click Load unpacked and pick the extracted folder containing manifest.json."
                        ]
                    ),
                    new InstallMethod(
                        "CRX3 Package (Enterprise / Managed Edge)",
                        "Packaged",
                        [
                            "Download ms-adblocker-edge.crx.",
                            "Configure ExtensionInstallForcelist using the Extension ID and your server's /dl/updates.xml URL."
                        ]
                    )
                ]
            ),
            "firefox" => new BrowserDownloadOption(
                Id: id,
                Name: entry.Name,
                ShortName: "Firefox",
                Engine: entry.Engine,
                MinVersion: entry.MinVersion,
                Tagline: "Built for Gecko MV3 with toolbar icon pinned automatically to the main navbar.",
                SupportsUpdatesXml: false,
                PrimaryArtifact: primary,
                FallbackArtifact: fallback,
                SecurityNote: "Standard Firefox Release requires add-ons to be signed by Mozilla AMO for permanent 1-click .xpi install. Unsigned .xpi installs permanently on Firefox Developer Edition, Nightly, and ESR (xpinstall.signatures.required = false), or loads on any Firefox via about:debugging.",
                InstallMethods:
                [
                    new InstallMethod(
                        "Load in Any Firefox (about:debugging)",
                        "Recommended",
                        [
                            "Download ms-adblocker-firefox.xpi (or the ZIP archive).",
                            "Open about:debugging#/runtime/this-firefox in the address bar.",
                            "Click Load Temporary Add-on… and select the .xpi file (or manifest.json from the unzipped folder).",
                            "The emerald MS-AdBlocker shield appears directly on the Firefox toolbar.",
                            "Click the shield once and grant all-sites permission if prompted."
                        ]
                    ),
                    new InstallMethod(
                        "Permanent .XPI Install (Dev Edition / Nightly / ESR)",
                        "Packaged",
                        [
                            "Open about:config and set xpinstall.signatures.required to false.",
                            "Drag ms-adblocker-firefox.xpi into the Firefox window, or open Add-ons Manager (Ctrl+Shift+A) → gear icon → Install Add-on From File…",
                            "Confirm Add to install permanently with the toolbar icon visible."
                        ]
                    )
                ]
            ),
            "brave" => new BrowserDownloadOption(
                Id: id,
                Name: entry.Name,
                ShortName: "Brave",
                Engine: entry.Engine,
                MinVersion: entry.MinVersion,
                Tagline: "Layer MS-AdBlocker's visual Element Picker and live Filtering Log alongside Brave.",
                SupportsUpdatesXml: true,
                PrimaryArtifact: primary,
                FallbackArtifact: fallback,
                SecurityNote: "Brave supports Chrome MV3 packages. Depending on OS policy, drag-and-drop .crx works directly on many builds; the ZIP unpacked install works everywhere.",
                InstallMethods:
                [
                    new InstallMethod(
                        "CRX3 Drag-and-Drop or Unpacked ZIP",
                        "Recommended",
                        [
                            "Download ms-adblocker-brave.crx (or extract ms-adblocker-brave.zip).",
                            "Open brave://extensions and enable Developer mode.",
                            "Drag the .crx file onto the extensions page, or click Load unpacked for the extracted folder."
                        ]
                    )
                ]
            ),
            "opera" => new BrowserDownloadOption(
                Id: id,
                Name: entry.Name,
                ShortName: "Opera",
                Engine: entry.Engine,
                MinVersion: entry.MinVersion,
                Tagline: "Compatible with Opera desktop and Opera GX using Chromium MV3 rulesets.",
                SupportsUpdatesXml: true,
                PrimaryArtifact: primary,
                FallbackArtifact: fallback,
                SecurityNote: "Opera allows local .crx drag-and-drop or unpacked ZIP loading via Developer Mode in opera://extensions.",
                InstallMethods:
                [
                    new InstallMethod(
                        "Install via opera://extensions",
                        "Recommended",
                        [
                            "Download ms-adblocker-opera.crx (or extract ms-adblocker-opera.zip).",
                            "Open opera://extensions and switch on Developer mode.",
                            "Drag the .crx onto the page and confirm installation, or click Load unpacked."
                        ]
                    )
                ]
            ),
            "safari" => new BrowserDownloadOption(
                Id: id,
                Name: entry.Name,
                ShortName: "Safari",
                Engine: entry.Engine,
                MinVersion: entry.MinVersion,
                Tagline: "Standard MV3 WebExtension source ready for Apple's Xcode converter on macOS.",
                SupportsUpdatesXml: false,
                PrimaryArtifact: primary,
                FallbackArtifact: null,
                SecurityNote: "Safari requires extensions to be wrapped and signed inside a macOS/iOS app using Xcode. Extract the ZIP below on a Mac and run the converter command.",
                InstallMethods:
                [
                    new InstallMethod(
                        "Convert with Xcode on macOS",
                        "macOS Required",
                        [
                            "Download and unzip ms-adblocker-safari-webext.zip on macOS.",
                            "Run the Safari Web Extension converter command in Terminal.",
                            "Open the generated Xcode project, click Run, and enable MS-AdBlocker under Safari → Settings → Extensions."
                        ],
                        CodeSnippet: "xcrun safari-web-extension-converter ./ms-adblocker-safari-webext --project-location ./MSAdBlockerSafari"
                    )
                ]
            ),
            _ => new BrowserDownloadOption(
                Id: id,
                Name: entry.Name,
                ShortName: entry.Name,
                Engine: entry.Engine,
                MinVersion: entry.MinVersion,
                Tagline: "Cross-browser MV3 extension package.",
                SupportsUpdatesXml: false,
                PrimaryArtifact: primary,
                FallbackArtifact: fallback,
                SecurityNote: "Load unpacked via your browser's extensions page.",
                InstallMethods: []
            )
        };
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        return $"{bytes / (1024.0 * 1024.0):F2} MB";
    }
}
