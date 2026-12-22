using Microsoft.AspNetCore.Mvc;
using MSAdBlocker.Web.Models;
using MSAdBlocker.Web.Services;

namespace MSAdBlocker.Web.Controllers;

public sealed class HomeController(ExtensionCatalogService catalogService) : Controller
{
    [HttpGet("/")]
    public IActionResult Index()
    {
        var catalog = catalogService.GetCatalog();
        var (detectedId, detectedName) = catalogService.DetectBrowser(Request.Headers.UserAgent.ToString());
        var recommended = catalog.Browsers.FirstOrDefault(b => b.Id == detectedId)
                          ?? catalog.Browsers.FirstOrDefault();

        var baseUrl = $"{Request.Scheme}://{Request.Host}".TrimEnd('/');
        var model = new LandingPageViewModel(
            Catalog: catalog,
            DetectedBrowserId: detectedId,
            DetectedBrowserName: detectedName,
            RecommendedBrowser: recommended,
            ServerBaseUrl: baseUrl,
            UpdatesXmlUrl: $"{baseUrl}/dl/updates.xml"
        );

        return View(model);
    }

    [HttpGet("/privacy")]
    public IActionResult Privacy()
    {
        ViewData["Catalog"] = catalogService.GetCatalog();
        return View();
    }

    [HttpGet("/Home/Error")]
    public IActionResult Error()
    {
        return View();
    }
}
