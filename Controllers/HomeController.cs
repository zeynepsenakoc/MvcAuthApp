using System.Reflection.Metadata;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using MvcAuthApp.Filters;

namespace MvcAuthApp.Controllers
{
    public class HomeController : Controller
    {
        public IActionResult Index()
        {
            return View();
        }

        public IActionResult Privacy()
        {
            return View();
        }

        [AllowAnonymous]
        public IActionResult Test()
        {
            return Content($"CurrentCulture: {System.Globalization.CultureInfo.CurrentCulture}, " +
                   $"CurrentUICulture: {System.Globalization.CultureInfo.CurrentUICulture}");
        }
        

        // SecretPage: sadece giriş yapılmış + aktif session olanlar erişebilir
        [Authorize] // cookie Authentication kontrolü
        [ServiceFilter(typeof(AuthSessionFilter))] // DB session kontrolü
        public IActionResult SecretPage()
        {
            ViewBag.Username = User.Identity?.Name; 
            ViewBag.SessionId = User.FindFirst("SessionId")?.Value;
            return View();
        }

        [Authorize(Roles = "Admin")]  //sadece admin rolü
        [ServiceFilter(typeof(AuthSessionFilter))] //aktif DB session şartı
        public IActionResult AdminPage()
        {
            ViewBag.Username = User.Identity?.Name;
            return View();
        }

    }
}