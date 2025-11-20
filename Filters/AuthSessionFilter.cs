using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.Controllers; // ekledik
using MvcAuthApp.Data;
using System.Linq;
using System.Security.Claims;
using MvcAuthApp.Models;

namespace MvcAuthApp.Filters
{
    public class AuthSessionFilter : IActionFilter
    {
        private readonly ApplicationDbContext _context;

        public AuthSessionFilter(ApplicationDbContext context)
        {
            _context = context;
        }

        public void OnActionExecuting(ActionExecutingContext context)
        {
            // Eğer API klasöründeyse filtreyi uygulatma
            if (context.ActionDescriptor is ControllerActionDescriptor cad)
            {
                if (cad.ControllerTypeInfo.Namespace?.Contains("Controllers.Api") == true)
                {
                    return; // API endpointlerini filtreleme
                }
            }

            // Eğer action [AllowAnonymous] ile işaretlenmişse filtreyi atla
            if (context.ActionDescriptor.EndpointMetadata.OfType<AllowAnonymousAttribute>().Any())
            {
                return;
            }

            var controller = context.ActionDescriptor.RouteValues["controller"];
            var action = context.ActionDescriptor.RouteValues["action"];

            // Auth controller’daki bazı action’lar login gerektirmesin
            if (controller == "Auth")
            {
                var allowActions = new[]
                {
                    "LoginRegister", "Login", "Register",
                    "CheckUsername", "CheckEmail",
                    "ForgotPassword", "ResetPassword",
                    "ConfirmEmail", "ResendConfirmationEmail",
                    "Verify2FA", "ResendTwoFactorCode",
                    "VerifyTotp"
                };

                if (allowActions.Contains(action))
                {
                    return; // serbest bırak
                }
            }

            // 🔹 Kullanıcı doğrulama
            var userPrincipal = context.HttpContext.User;

            Console.WriteLine($"[AuthFilter] IsAuthenticated={userPrincipal?.Identity?.IsAuthenticated}");
            Console.WriteLine($"[AuthFilter] Name={userPrincipal?.FindFirst(ClaimTypes.Name)?.Value}");
            Console.WriteLine($"[AuthFilter] SessionId={userPrincipal?.FindFirst("SessionId")?.Value}");

            if (userPrincipal?.Identity?.IsAuthenticated != true)
            {
                Console.WriteLine("[AuthFilter] Kullanıcı doğrulanmamış → LoginRegister’a yönlendiriliyor.");
                context.Result = new RedirectToActionResult("LoginRegister", "Auth", null);
                return;
            }

            var username = userPrincipal.FindFirst(ClaimTypes.Name)?.Value;
            var sessionId = userPrincipal.FindFirst("SessionId")?.Value;

            if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(sessionId))
            {
                Console.WriteLine("[AuthFilter] Username veya SessionId boş → LoginRegister.");
                context.Result = new RedirectToActionResult("LoginRegister", "Auth", null);
                return;
            }

            //  Session DB kontrolü
            var session = _context.UserSessions
                .FirstOrDefault(s => s.SessionId == sessionId && s.IsActive);

            if (session == null)
            {
                Console.WriteLine($"[AuthFilter] Session DB’de bulunamadı veya pasif → {sessionId}");
                context.HttpContext.Session.Clear();
                context.Result = new RedirectToActionResult("LoginRegister", "Auth", null);
                return;
            }

            Console.WriteLine($"[AuthFilter] Session geçerli, kullanıcı erişime devam ediyor: {username}");

            var user = _context.Users.FirstOrDefault(u => u.Username == username);
            if (user != null)
            {
                context.HttpContext.Items["User"] = user;
                Console.WriteLine($"[AuthFilter] HttpContext.Items['User'] set edildi → {user.Username}, Avatar={user.ProfileImagePath}");
            }
            else
            {
                Console.WriteLine($"[AuthFilter] Kullanıcı DB'de bulunamadı: {username}");
            }

        }

        public void OnActionExecuted(ActionExecutedContext context)
        {
            // boş
        }
    }
}