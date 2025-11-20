// Services/ClientIpResolver.cs
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Caching.Memory;
using System.Net;
using Polly;
using Polly.Extensions.Http;

namespace MvcAuthApp.Services;

public interface IClientIpResolver
{
    Task<string> GetClientIpAsync(HttpContext? context = null);
}

public class ClientIpResolver : IClientIpResolver
{
    private readonly IHttpContextAccessor _accessor;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IMemoryCache _cache;

    public ClientIpResolver(IHttpContextAccessor accessor, IHttpClientFactory httpClientFactory, IMemoryCache cache)
    {
        _accessor = accessor;
        _httpClientFactory = httpClientFactory;
        _cache = cache;
    }

    public async Task<string> GetClientIpAsync(HttpContext? context = null)
    {
        context ??= _accessor.HttpContext;
        if (context == null) return "unknown";

        var headers = context.Request.Headers;

        // 1. Cloudflare (en güvenilir)
        if (headers.TryGetValue("CF-Connecting-IP", out var cfIp) && IsValidPublicIp(cfIp))
            return cfIp.ToString();

        // 2. X-Forwarded-For (sadece güvenilir proxy'lerden kabul et - Cloudflare, Nginx, Load Balancer)
        if (headers.TryGetValue("X-Forwarded-For", out var xff))
        {
            var ips = xff.ToString().Split(',', StringSplitOptions.RemoveEmptyEntries)
                              .Select(s => s.Trim())
                              .Where(IsValidPublicIp);

            var firstRealIp = ips.FirstOrDefault();
            if (firstRealIp != null)
                return firstRealIp;
        }

        // 3. RemoteIpAddress (son çare)
        var remoteIp = context.Connection.RemoteIpAddress;
        if (remoteIp != null)
        {
            // IPv6 mapped IPv4 (::ffff:192.168.1.1) → 192.168.1.1 yap
            if (remoteIp.IsIPv4MappedToIPv6)
                remoteIp = remoteIp.MapToIPv4();

            if (IsValidPublicIp(remoteIp.ToString()))
                return remoteIp.ToString();
        }

        // 4. ipify fallback + 2 dakika cache (çok nadir çalışır)
        return await _cache.GetOrCreateAsync<string>("fallback_ip_v2", async entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(2);

            try
            {
                var client = _httpClientFactory.CreateClient();
                var json = await client.GetStringAsync("https://api.ipify.org?format=json");
                return System.Text.Json.JsonDocument.Parse(json)
                    .RootElement.GetProperty("ip").GetString() ?? "unknown";
            }
            catch
            {
                return "unknown ";
            }
        });
    }

    private static bool IsValidPublicIp(string? ipString)
    {
        if (string.IsNullOrWhiteSpace(ipString)) return false;
        return IPAddress.TryParse(ipString, out var ip) &&   // <-- tek satırda kontrol
            !IPAddress.IsLoopback(ip) &&
            !IsPrivateNetwork(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip);
    }

    private static bool IsPrivateNetwork(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        return ip.AddressFamily switch
        {
            System.Net.Sockets.AddressFamily.InterNetwork => // IPv4
                bytes[0] == 10 ||
                (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
                (bytes[0] == 192 && bytes[1] == 168),
            System.Net.Sockets.AddressFamily.InterNetworkV6 => // IPv6
                bytes[0] == 0xfc || bytes[0] == 0xfd, // Unique Local Address
            _ => false
        };
    }
}