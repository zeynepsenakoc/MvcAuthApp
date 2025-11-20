using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;

namespace MvcAuthApp.Middlewares
{
    public class DynamicCookieAuthenticationMiddleware
    {
        private readonly RequestDelegate _next;

        public DynamicCookieAuthenticationMiddleware(RequestDelegate next)
        {
            _next = next;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            // Kullanıcı adını cookie’den çek
            var usernameCookie = context.Request.Cookies["DynamicUser"];

            if (!string.IsNullOrEmpty(usernameCookie))
            {
                // Eğer kullanıcıya özel cookie varsa → Scheme'i ayarla
                context.Items["DynamicScheme"] = $"Cookies_{usernameCookie}";
            }
            else
            {
                // Varsayılan cookie
                context.Items["DynamicScheme"] = "Cookies";
            }

            await _next(context);
        }
    }
}