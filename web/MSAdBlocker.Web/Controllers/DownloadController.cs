using System.Security;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using MSAdBlocker.Web.Services;

namespace MSAdBlocker.Web.Controllers;

public sealed class DownloadController(ExtensionCatalogService catalogService) : Controller
{
    [HttpGet("/download/{browser}/{format}")]
    public IActionResult Download(string browser, string format)
    {
        var resolved = catalogService.ResolveArtifactPath(browser, format);
        if (resolved is null)
        {
            return NotFound(new { error = "Requested extension package was not found." });
        }

        var (fullPath, artifact) = resolved.Value;
        return PhysicalFile(fullPath, artifact.MimeType, artifact.FileName);
    }

    [HttpGet("/dl/updates.xml")]
    public IActionResult UpdatesXml()
    {
        var catalog = catalogService.GetCatalog();
        if (!catalog.IsReady || string.IsNullOrWhiteSpace(catalog.ExtensionId))
        {
            return NotFound("Catalog is not built yet.");
        }

        var baseUrl = $"{Request.Scheme}://{Request.Host}".TrimEnd('/');
        var codebaseUrl = $"{baseUrl}/dl/chrome/ms-adblocker-chrome.crx";

        var xml = new StringBuilder()
            .AppendLine("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
            .AppendLine("<gupdate xmlns=\"http://www.google.com/update2/response\" protocol=\"2.0\">")
            .AppendLine($"  <app appid=\"{SecurityElement.Escape(catalog.ExtensionId)}\">")
            .AppendLine($"    <updatecheck codebase=\"{SecurityElement.Escape(codebaseUrl)}\" version=\"{SecurityElement.Escape(catalog.Version)}\" />")
            .AppendLine("  </app>")
            .AppendLine("</gupdate>")
            .ToString();

        return Content(xml, "application/xml", Encoding.UTF8);
    }

    [HttpGet("/api/catalog")]
    public IActionResult Catalog()
    {
        return Ok(catalogService.GetCatalog());
    }
}
