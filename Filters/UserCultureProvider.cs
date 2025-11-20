using Microsoft.AspNetCore.Localization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Http;
using MvcAuthApp.Data;

namespace MvcAuthApp.Filters
{
    // Kullanıcının veritabanındaki Locale bilgisine göre dil belirleyen özel provider
    public class UserCultureProvider : RequestCultureProvider
    {
        private readonly IServiceProvider _serviceProvider;

        public UserCultureProvider(IServiceProvider serviceProvider)
        {
            _serviceProvider = serviceProvider;
        }

        public override async Task<ProviderCultureResult?> DetermineProviderCultureResult(HttpContext httpContext)
        {
            if (httpContext.User?.Identity?.IsAuthenticated != true)
                return await Task.FromResult<ProviderCultureResult?>(null);

            using var scope = _serviceProvider.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

            var username = httpContext.User.Identity?.Name;
            var user = db.Users.FirstOrDefault(u => u.Username == username);

            if (!string.IsNullOrEmpty(user?.Locale))
                return new ProviderCultureResult(user.Locale, user.Locale);

            return await Task.FromResult<ProviderCultureResult?>(null);
        }
    }
}