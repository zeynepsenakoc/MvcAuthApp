// Services/RiskEngineService.cs
using MvcAuthApp.Data;
using MvcAuthApp.Models;
using System.Collections.Generic;
using System;

namespace MvcAuthApp.Services
{
    public record RiskResult(int Score, string RiskType, bool Block, bool ForceMfa);

    public class RiskEngineService
    {
        private readonly ApplicationDbContext _context;
        private readonly IGeoIPService _geo;
        private readonly IClientIpResolver _ipResolver;

        // Yüksek risk ülkeler (2025 güncel)
        private static readonly HashSet<string> HighRiskCountries = new(StringComparer.OrdinalIgnoreCase)
        {
            "Iran", "Islamic Republic of Iran",
            "Russia", "Russian Federation",
            "North Korea", "DPRK",
            "Nigeria", "Afghanistan", "Pakistan", "Vietnam", "Belarus",
            "China", "People's Republic of China",
            "Syria", "Yemen", "Cuba", "Venezuela", "Sudan"
        };

        private static readonly string[] DataCenterKeywords = 
        {
            "hosting", "datacenter", "data center", "cloud", "aws", "amazon", "google", "azure",
            "digitalocean", "ovh", "hetzner", "contabo", "vultr", "linode", "mullvad", "nordvpn",
            "surfshark", "protonvpn", "expressvpn", "private internet access", "cloudflare", "akamai"
        };

        public RiskEngineService(ApplicationDbContext context, IGeoIPService geo, IClientIpResolver ipResolver)
        {
            _context = context;
            _geo = geo;
            _ipResolver = ipResolver;
        }

        private string AppendRiskType(string current, string tag)
        {
            if (string.IsNullOrWhiteSpace(tag)) return current;
            if (string.IsNullOrWhiteSpace(current) || current == "None") return tag;
            if (current.Contains(tag, StringComparison.OrdinalIgnoreCase)) return current;
            return current + "+" + tag;
        }

        private double HaversineKm(double lat1, double lon1, double lat2, double lon2)
        {
            const double R = 6371.0;
            double dLat = (lat2 - lat1) * Math.PI / 180.0;
            double dLon = (lon2 - lon1) * Math.PI / 180.0;
            double a = Math.Sin(dLat / 2) * Math.Sin(dLat / 2) +
                       Math.Cos(lat1 * Math.PI / 180.0) * Math.Cos(lat2 * Math.PI / 180.0) *
                       Math.Sin(dLon / 2) * Math.Sin(dLon / 2);
            double c = 2 * Math.Atan2(Math.Sqrt(a), Math.Sqrt(1 - a));
            return R * c;
        }

        private int ComputeDeviceRisk(User user, string fpNow, ref string riskType)
        {
            if (string.IsNullOrWhiteSpace(fpNow)) return 0;

            var fpOld = user.LastKnownDevice;

            if (string.IsNullOrWhiteSpace(fpOld))
                return 0; // İlk giriş → baseline

            if (string.Equals(fpOld, fpNow, StringComparison.OrdinalIgnoreCase))
                return 0; // Aynı cihaz

            // YENİ CİHAZ → +70 puan (FingerprintJS ile 128-bit ID gelince bu altın değerinde)
            riskType = AppendRiskType(riskType, "NewDevice");
            return 70;
        }

        private int ComputeCountryRisk(string? newCountry, string? lastCountry, ref string riskType)
        {
            if (string.IsNullOrWhiteSpace(newCountry) || string.IsNullOrWhiteSpace(lastCountry))
                return 0;

            if (string.Equals(newCountry, lastCountry, StringComparison.OrdinalIgnoreCase))
                return 0;

            if (HighRiskCountries.Contains(newCountry))
            {
                riskType = AppendRiskType(riskType, "HighRiskCountry");
                return 80;
            }

            riskType = AppendRiskType(riskType, "NewCountry");
            return 30;
        }

        private int ComputeImpossibleTravel(User user, double currentLat, double currentLon, string? newCountry, DateTime nowUtc, ref string riskType)
        {
            if (user.LastLoginAt == null || user.LastKnownLatitude == null || user.LastKnownLongitude == null)
                return 0;

            var minutesDiff = (nowUtc - user.LastLoginAt.Value).TotalMinutes;
            if (minutesDiff <= 10) return 0;

            var distanceKm = HaversineKm(user.LastKnownLatitude.Value, user.LastKnownLongitude.Value, currentLat, currentLon);
            var speedKmh = distanceKm / (minutesDiff / 60.0);

            if (speedKmh > 1100) // Mach 1+
            {
                riskType = AppendRiskType(riskType, "ImpossibleTravel");
                return 90;
            }
            if (speedKmh > 850 && minutesDiff < 240)
            {
                riskType = AppendRiskType(riskType, "SuspiciousTravel");
                return 65;
            }
            if (speedKmh > 500 && minutesDiff < 90)
            {
                riskType = AppendRiskType(riskType, "FastTravel");
                return 40;
            }

            return 0;
        }

        private int ComputeVpnRisk(string? isp, string? org, ref string riskType)
        {
            var text = $"{isp} {org}".ToLowerInvariant();
            if (DataCenterKeywords.Any(k => text.Contains(k.ToLowerInvariant())))
            {
                riskType = AppendRiskType(riskType, "DataCenterVPN");
                return 55;
            }
            return 0;
        }

        private int ComputeNightRisk(DateTime nowUtc, ref string riskType)
        {
            int hour = nowUtc.Hour;
            if (hour >= 0 && hour <= 5)
            {
                riskType = AppendRiskType(riskType, "UnusualLoginTime");
                return 25;
            }
            return 0;
        }

        private int ComputeFailedLoginRisk(User user, ref string riskType)
        {
            int attempts = user.FailedLoginAttempts;
            if (attempts >= 10) { riskType = AppendRiskType(riskType, "BruteForce"); return 90; }
            if (attempts >= 7) return 70;
            if (attempts >= 5) return 50;
            if (attempts >= 3) return 30;
            return 0;
        }

        public async Task<RiskResult> Evaluate(User user, string? currentIp, string? userAgent, string? deviceFingerprint = null)
        {
            int score = 0;
            string riskType = "None";
            var nowUtc = DateTime.UtcNow;

            // Gerçek IP'yi resolver'dan al (controller'dan geleni ezer)
            var realIp = await _ipResolver.GetClientIpAsync();
            if (!string.IsNullOrWhiteSpace(realIp) && realIp != "unknown")
                currentIp = realIp;

            var geo = await _geo.LookupAsync(realIp ?? "");
            string? country = geo.Country;
            double lat = geo.Latitude ?? 0;
            double lon = geo.Longitude ?? 0;
            string? isp = geo.Isp;
            string? org = geo.Org;

            // 1. Failed login
            score += ComputeFailedLoginRisk(user, ref riskType);

            // 2. New IP
            if (!string.Equals(user.LastKnownIp, currentIp, StringComparison.OrdinalIgnoreCase))
            {
                score += 35;
                riskType = AppendRiskType(riskType, "NewIP");
            }

            // 3. Country risk
            score += ComputeCountryRisk(country, user.LastKnownCountry, ref riskType);

            // 4. Impossible travel
            if (geo.Latitude.HasValue && geo.Longitude.HasValue)
                score += ComputeImpossibleTravel(user, lat, lon, country, nowUtc, ref riskType);

            // 5. Device fingerprint (FingerprintJS hazır!)
            string fpNow = !string.IsNullOrWhiteSpace(deviceFingerprint) ? deviceFingerprint : NormalizeFingerprint(userAgent);
            score += ComputeDeviceRisk(user, fpNow, ref riskType);

            // 6. VPN / Datacenter
            score += ComputeVpnRisk(isp, org, ref riskType);

            // 7. Night login
            score += ComputeNightRisk(nowUtc, ref riskType);

            // 8. High risk ülke ekstra boost
            if (HighRiskCountries.Contains(country))
            {
                score += 30;
                riskType = AppendRiskType(riskType, "HighRiskCountry");
            }

            // KARAR (2025 Banka Standardı)
            bool block = score >= 150;
            bool forceMfa = score >= 70 || block;

            if (block) riskType = AppendRiskType(riskType, "Critical");
            else if (forceMfa) riskType = AppendRiskType(riskType, "HighRisk");
            else if (score >= 40) riskType = AppendRiskType(riskType, "MediumRisk");
            else riskType = "LowRisk";

            return new RiskResult(score, riskType, block, forceMfa);
        }

        // Geri uyumluluk için eski imzayı da bırak (isteğe bağlı)
        public Task<RiskResult> Evaluate(User user, string? currentIp, string? userAgent) 
            => Evaluate(user, currentIp, userAgent, null);

        // UA → sade fingerprint (fallback olarak kalıyor)
        private string NormalizeFingerprint(string? ua)
        {
            if (string.IsNullOrEmpty(ua)) return "unknown";
            ua = ua.ToLowerInvariant();
            bool isMac = ua.Contains("mac os") || ua.Contains("macintosh");
            bool isWin = ua.Contains("windows");
            bool isLinux = ua.Contains("linux");
            bool isSafari = ua.Contains("safari") && !ua.Contains("chrome");
            bool isChrome = ua.Contains("chrome");
            bool isFirefox = ua.Contains("firefox");
            string os = isMac ? "macos" : isWin ? "windows" : isLinux ? "linux" : "other";
            string browser = isSafari ? "safari" : isChrome ? "chrome" : isFirefox ? "firefox" : "other";
            return $"{os}-{browser}";
        }
    }
}