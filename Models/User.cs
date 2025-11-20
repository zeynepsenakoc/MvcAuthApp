using System.ComponentModel.DataAnnotations;

namespace MvcAuthApp.Models
{
    public class User
    {
        [Key]
        public int Id { get; set; }

        [Required]
        public string Username { get; set; } = null!;

        [Required] 
        public string PasswordHash { get; set; } = null!;
        public bool IsLoggedIn { get; set; } = false; //kullanıcı giriş yaptı mı
        public string? SessionId { get; set; } // Her oturuma özel ID atadım çünkü birinden çıkınca hepsinden çıkıyodu

        public string Email { get; set; } = string.Empty;   //email

        public int FailedLoginAttempts { get; set; } = 0;  //kaç kez başarısız giriş yapıldı
        public DateTime? LockoutEnd { get; set; } //hesap ne zamnana kadar kitli

        public bool EmailConfirmed { get; set; } = false;
        public string? EmailConfirmationToken { get; set; } 

        public DateTime? EmailConfirmationExpiration { get; set; }

        [Required]
        public string Role { get; set; } = "User"; // default: User

        [MaxLength(80)]
        public string? DisplayName { get; set; }   //ekranda görünen isim

        [MaxLength(16)]
        public string? Theme { get; set; }     //light dark sistem

        [MaxLength(10)]
        public string? Locale { get; set; }   //tr-TR, en-Us system

        public bool TwoFactorEnabled { get; set; } = false;   // 2FA açık mı
        public string? TwoFactorCode { get; set; }            // son gönderilen 6 haneli kod
        public DateTime? TwoFactorExpiry { get; set; }        // kodun son kullanma zamanı (UTC)
        public string? TotpSecretKey { get; set; } //TOTP
        public DateTime? TotpActivatedAt { get; set; } //TOTP

        public string? RecoveryCodesJson { get; set; }

        public int TotpFailedAttempts { get; set; } = 0;   // TOTP yanlış deneme sayısı
        public DateTime? TotpLockoutEnd { get; set; }      // TOTP giriş kilit bitiş zamanı

        [MaxLength(200)]
        public string? ProfileImagePath { get; set; }  // nullable yap, herkesin resmi olmayabilir

        public DateTime? LastPasswordChangeAt { get; set; }

        [MaxLength(64)]
        public string? LastKnownIp { get; set; }

        [MaxLength(64)]
        public string? LastKnownCountry { get; set; }

        public DateTime? LastLoginAt { get; set; }

        [MaxLength(300)]
        public string? LastKnownDevice { get; set; }
        public double? LastKnownLatitude { get; set; }
        public double? LastKnownLongitude { get; set; }


    }
}