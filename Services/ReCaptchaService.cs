using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;

namespace MvcAuthApp.Services
{
    public class ReCaptchaService
    {
        private readonly IConfiguration _config;
        private readonly HttpClient _http;

        public ReCaptchaService(IConfiguration config, HttpClient http)
        {
            _config = config;
            _http = http;
        }

        public async Task<bool> VerifyAsync(string token, string? remoteIp = null)
        {
            if (string.IsNullOrEmpty(token)) return false;

            var secret = _config["GoogleReCaptcha:SecretKey"];
            var url = $"https://www.google.com/recaptcha/api/siteverify?secret={secret}&response={token}";

            if (!string.IsNullOrEmpty(remoteIp))
                url += $"&remoteip={remoteIp}";

            var response = await _http.PostAsync(url, null);
            var json = await response.Content.ReadAsStringAsync();

            using var doc = JsonDocument.Parse(json);
            return doc.RootElement.TryGetProperty("success", out var success) && success.GetBoolean();
        }
    }
}