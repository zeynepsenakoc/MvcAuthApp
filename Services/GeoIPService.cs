using System.Net.Http;
using Microsoft.Extensions.Configuration;
using System.Text.Json;
using Serilog;

public record GeoIpResult(
    string? Country,
    string? City,
    double? Latitude,
    double? Longitude,
    string? Isp,
    string? Org
);

public interface IGeoIPService
{
    Task<GeoIpResult> LookupAsync(string ip);
}

public class GeoIPService : IGeoIPService
{
    private readonly HttpClient _http;
    private readonly IConfiguration _config;

    public GeoIPService(HttpClient http, IConfiguration config)
    {
        _http = http;
        _config = config;
    }

    public async Task<GeoIpResult> LookupAsync(string ip)
    {
        if (string.IsNullOrWhiteSpace(ip))
        {
            Log.Warning("[GeoIP] IP boş geldi, lookup atlandı.");
            return new GeoIpResult(null, null, null, null, null, null);
        }

        // ipwho.is (primary)
        try
        {
            var url = $"https://ipwho.is/{ip}";
            var resp = await _http.GetStringAsync(url);
            using var doc = JsonDocument.Parse(resp);
            var root = doc.RootElement;

            if (root.TryGetProperty("success", out var suc) && suc.ValueKind == JsonValueKind.True)
            {
                string? country = root.GetProperty("country").GetString();
                string? city = root.GetProperty("city").GetString();
                double? lat = root.GetProperty("latitude").GetDouble();
                double? lon = root.GetProperty("longitude").GetDouble();

                string? isp =
                    root.TryGetProperty("connection", out var con) &&
                    con.TryGetProperty("isp", out var ispProp)
                        ? ispProp.GetString()
                        : null;

                string? org =
                    root.TryGetProperty("connection", out var con2) &&
                    con2.TryGetProperty("org", out var orgProp)
                        ? orgProp.GetString()
                        : null;

                return new GeoIpResult(country, city, lat, lon, isp, org);
            }

            Log.Warning("[GeoIP] ipwho.is başarısız, fallback ip-api.com deneniyor ({IP})", ip);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "[GeoIP] ipwho.is hatası: {Message}, fallback ip-api.com deneniyor", ex.Message);
        }

        // ip-api.com (fallback)
        try
        {
            var url2 = $"https://ip-api.com/json/{ip}?fields=status,message,country,city,lat,lon,isp,org";
            var resp2 = await _http.GetStringAsync(url2);
            using var doc2 = JsonDocument.Parse(resp2);
            var root2 = doc2.RootElement;

            if (root2.TryGetProperty("status", out var status) && status.GetString() == "success")
            {
                string? country = root2.TryGetProperty("country", out var c) ? c.GetString() : null;
                string? city = root2.TryGetProperty("city", out var s) ? s.GetString() : null;
                double? lat = root2.TryGetProperty("lat", out var lt) ? lt.GetDouble() : null;
                double? lon = root2.TryGetProperty("lon", out var ln) ? ln.GetDouble() : null;

                string? isp = root2.TryGetProperty("isp", out var isp2) ? isp2.GetString() : null;
                string? org = root2.TryGetProperty("org", out var org2) ? org2.GetString() : null;

                return new GeoIpResult(country, city, lat, lon, isp, org);
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "[GeoIP ERROR] ip-api.com Lookup başarısız: {Message}", ex.Message);
        }

        Log.Warning("[GeoIP] Tüm lookup servisleri başarısız ({IP})", ip);

        // Fallback
        return new GeoIpResult("Unknown", "Unknown", 39.9334, 32.8597, null, null);
    }
}