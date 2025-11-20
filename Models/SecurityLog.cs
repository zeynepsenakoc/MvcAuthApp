using System;
using System.ComponentModel.DataAnnotations;

namespace MvcAuthApp.Models
{
    public class SecurityLog
    {
        [Key]
        public int Id { get; set; }

        // Örn: Login_Success, Login_Failed, MFA_Required, TOTP_Failed, Password_Reset
        [MaxLength(50)]
        public string EventType { get; set; } = "";

        [MaxLength(100)]
        public string Username { get; set; } = "";

        // IP bilgisi
        [MaxLength(64)]
        public string? IpAddress { get; set; }

        // Cihaz bilgisi (ör: Windows 10 / iPhone 15, Chrome 120)
        [MaxLength(200)]
        public string? DeviceInfo { get; set; }

        // Browser user agent
        [MaxLength(300)]
        public string? UserAgent { get; set; }

        // Ülke — IP’den çıkarılacak (GeoIP API ile)
        [MaxLength(64)]
        public string? Country { get; set; }

        // Şehir
        [MaxLength(64)]
        public string? City { get; set; }

        // Başarılı mı / başarısız mı
        public bool Success { get; set; } = false;

        // Risk Skoru (0–100)
        public int RiskScore { get; set; } = 0;

        // Risk kategorisi
        // Örn: "NewIP", "ImpossibleTravel", "FailedAttempts", "Trusted"
        [MaxLength(50)]
        public string? RiskType { get; set; }

        // Giriş türü (Password, TOTP, RecoveryCode)
        [MaxLength(50)]
        public string? LoginMethod { get; set; }

        // Ek açıklamalar
        public string? Details { get; set; }

        // Log zamanı
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    }
}