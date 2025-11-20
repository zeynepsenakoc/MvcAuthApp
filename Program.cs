using MvcAuthApp.Data;
using MvcAuthApp;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authentication.Cookies;
using MvcAuthApp.Filters;
using BCryptNet = BCrypt.Net.BCrypt;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;
using Serilog;
using Microsoft.AspNetCore.Localization;
using Microsoft.Extensions.Options;
using System.Globalization;
using MvcAuthApp.Resources;
using MvcAuthApp.Services;
using Microsoft.AspNetCore.HttpOverrides;
using System.Net.Http;
using Polly;
using Polly.Extensions.Http;

// Serilog
Log.Logger = new LoggerConfiguration()
    .MinimumLevel.Debug()
    .WriteTo.Console()
    .WriteTo.File("Logs/app_log.txt", rollingInterval: RollingInterval.Day)
    .CreateLogger();

var builder = WebApplication.CreateBuilder(args);
builder.Host.UseSerilog();

// Database
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("DefaultConnection")));

// Session
builder.Services.AddSession(options =>
{
    options.IdleTimeout = TimeSpan.FromMinutes(30);
    options.Cookie.HttpOnly = true;
    options.Cookie.IsEssential = true;
});

// Auth
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Auth/LoginRegister";
        options.LogoutPath = "/Auth/Logout";
        options.AccessDeniedPath = "/Auth/AccessDenied";
        options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
        options.Cookie.HttpOnly = true;
    });

// Antiforgery
builder.Services.AddAntiforgery(o => o.HeaderName = "X-CSRF-TOKEN");

// Filters
builder.Services.AddScoped<AuthSessionFilter>();

// Localization
builder.Services.AddLocalization(o => o.ResourcesPath = "");
builder.Services.AddHttpContextAccessor();
builder.Services.AddSingleton<IConfigureOptions<RequestLocalizationOptions>>(sp =>
{
    return new ConfigureOptions<RequestLocalizationOptions>(options =>
    {
        var cultures = new[]
        {
            new CultureInfo("tr-TR"),
            new CultureInfo("en-US"),
            new CultureInfo("de-DE"),
            new CultureInfo("fr-FR"),
            new CultureInfo("ar-SA")
        };

        options.DefaultRequestCulture = new RequestCulture("tr-TR");
        options.SupportedCultures = cultures;
        options.SupportedUICultures = cultures;

        options.RequestCultureProviders = new List<IRequestCultureProvider>
        {
            new UserCultureProvider(sp),
            new CookieRequestCultureProvider(),
            new QueryStringRequestCultureProvider()
        };
    });
});

// MVC + Localizer
builder.Services.AddControllersWithViews(o => o.Filters.Add<AuthSessionFilter>())
    .AddViewLocalization()
    .AddDataAnnotationsLocalization(o =>
        o.DataAnnotationLocalizerProvider = (_, factory) =>
            factory.Create(typeof(SharedResource)));

// RateLimit
builder.Services.AddRateLimiter(options =>
{
    options.AddPolicy("LoginPolicy", ctx =>
    {
        var ip = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        return RateLimitPartition.GetFixedWindowLimiter(ip, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 20,
            Window = TimeSpan.FromMinutes(5)
        });
    });
});

// Services
builder.Services.AddTransient<EmailService>();
builder.Services.AddHttpClient<ReCaptchaService>(c => c.Timeout = TimeSpan.FromSeconds(5));
builder.Services.AddScoped<RiskEngineService>();
builder.Services.AddHttpClient<IGeoIPService, GeoIPService>();

builder.Services.AddHttpClient();                 // Genel HttpClientFactory
builder.Services.AddMemoryCache();                 // Cache için
builder.Services.AddSingleton<IClientIpResolver, ClientIpResolver>(); // ANAHTAR SATIR
// HSTS
builder.Services.AddHsts(o =>
{
    o.MaxAge = TimeSpan.FromDays(365);
    o.IncludeSubDomains = true;
});

var app = builder.Build();

//
// MIDDLEWARE SIRASI
//

// 2) ForwardedHeaders
var fwd = new ForwardedHeadersOptions
{
    ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto,
    RequireHeaderSymmetry = false,
    ForwardLimit = null
};
fwd.KnownNetworks.Clear();
fwd.KnownProxies.Clear();

app.UseForwardedHeaders(fwd);

// 3) Etkili IP log
app.Use(async (ctx, next) =>
{
    Console.WriteLine($"🌍 EFFECTIVE CLIENT IP = {ctx.Connection.RemoteIpAddress}");
    await next();
});

// Exception
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}
else
{
    app.UseDeveloperExceptionPage();
}

app.UseHttpsRedirection();

// Security headers
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    ctx.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    await next();
});

// Localization cookie
app.Use(async (ctx, next) =>
{
    if (!ctx.Request.Cookies.ContainsKey(CookieRequestCultureProvider.DefaultCookieName))
    {
        ctx.Response.Cookies.Append(
            CookieRequestCultureProvider.DefaultCookieName,
            CookieRequestCultureProvider.MakeCookieValue(new RequestCulture("tr-TR")),
            new CookieOptions { Expires = DateTimeOffset.UtcNow.AddYears(1) }
        );
    }
    await next();
});

// Localization
app.UseRequestLocalization(app.Services.GetRequiredService<IOptions<RequestLocalizationOptions>>().Value);

app.UseStaticFiles();
app.UseSession();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

// Routes
app.MapControllers();
app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}");

try { app.Run(); }
finally { Log.CloseAndFlush(); }