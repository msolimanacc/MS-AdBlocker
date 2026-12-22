using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.FileProviders;
using MSAdBlocker.Web.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();
builder.Services.AddSingleton<ExtensionCatalogService>();
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
});

var app = builder.Build();

app.UseForwardedHeaders();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

// Security headers
app.Use(async (context, next) =>
{
    context.Response.Headers.TryAdd("X-Content-Type-Options", "nosniff");
    context.Response.Headers.TryAdd("Referrer-Policy", "strict-origin-when-cross-origin");
    context.Response.Headers.TryAdd("X-Frame-Options", "SAMEORIGIN");
    await next();
});

// Ensure wwwroot/dl exists so PhysicalFileProvider never fails on first boot
var dlPath = Path.Combine(app.Environment.WebRootPath, "dl");
Directory.CreateDirectory(dlPath);

var contentTypeProvider = new FileExtensionContentTypeProvider();
contentTypeProvider.Mappings[".crx"] = "application/x-chrome-extension";
contentTypeProvider.Mappings[".xpi"] = "application/x-xpinstall";
contentTypeProvider.Mappings[".zip"] = "application/zip";
contentTypeProvider.Mappings[".xml"] = "application/xml";
contentTypeProvider.Mappings[".json"] = "application/json";

// Serve dynamic/build-time extension packages under /dl with accurate MIME types
app.UseStaticFiles(new StaticFileOptions
{
    FileProvider = new PhysicalFileProvider(dlPath),
    RequestPath = "/dl",
    ContentTypeProvider = contentTypeProvider,
    ServeUnknownFileTypes = false,
    OnPrepareResponse = ctx =>
    {
        var ext = Path.GetExtension(ctx.File.Name).ToLowerInvariant();
        if (ext is ".crx" or ".xpi" or ".zip")
        {
            ctx.Context.Response.Headers.ContentDisposition =
                $"attachment; filename=\"{ctx.File.Name}\"";
            ctx.Context.Response.Headers.CacheControl = "public, max-age=300";
        }
    }
});

app.UseStaticFiles();
app.UseRouting();
app.UseAuthorization();

app.MapStaticAssets();

app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}")
    .WithStaticAssets();

app.Run();
