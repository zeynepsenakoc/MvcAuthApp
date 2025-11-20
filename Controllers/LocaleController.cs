using Microsoft.AspNetCore.Localization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using MvcAuthApp.Data;
using System.Linq;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;

namespace MvcAuthApp.Controllers
{
    [AllowAnonymous]
    [Route("[controller]/[action]")]
    public class LocaleController : Controller
    {
        private readonly ApplicationDbContext _context;

        public LocaleController(ApplicationDbContext context)
        {
            _context = context;
        }

        [HttpPost]
        public IActionResult Set(string culture, string returnUrl = "/")
        {
            if (string.IsNullOrWhiteSpace(culture))
                culture = "tr-TR"; // Default Türkçe

            // Cookie’ye kültürü yaz
            Response.Cookies.Append(
                CookieRequestCultureProvider.DefaultCookieName,
                CookieRequestCultureProvider.MakeCookieValue(new RequestCulture(culture)),
                new CookieOptions { Expires = DateTimeOffset.UtcNow.AddYears(1) }
            );

            // Eğer kullanıcı login ise veritabanına da kaydet
            if (User.Identity?.IsAuthenticated == true)
            {
                var username = User.Identity.Name;
                var user = _context.Users.FirstOrDefault(u => u.Username == username);
                if (user != null)
                {
                    user.Locale = culture;
                    _context.SaveChanges();
                }
            }

            // Geri yönlendirme
            return LocalRedirect(returnUrl);
        }

        [HttpGet]
        public IActionResult Get()
        {
            var feature = HttpContext.Features.Get<IRequestCultureFeature>();
            var locale = feature?.RequestCulture.Culture.Name ?? "tr-TR";
            return Json(new { locale });
        }
    }
}