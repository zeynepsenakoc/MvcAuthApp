using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Rendering;
using MvcAuthApp.Data;
using MvcAuthApp.Models;
using System.Linq;
using System.Security.Claims;
using OtpNet;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;

namespace MvcAuthApp.Controllers
{
    [Authorize]
    public class ProfileController : Controller
    {
        private readonly ApplicationDbContext _context;
        public ProfileController(ApplicationDbContext context) { _context = context; }

        // GET: /Profile
        public IActionResult Index()
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrEmpty(userId)) return RedirectToAction("LoginRegister", "Auth");

            var user = _context.Users.FirstOrDefault(u => u.Id == int.Parse(userId));
            if (user == null) return NotFound();

            return View(user);
        }

        // PROFİL GÜNCELLEME
        public IActionResult Edit()
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrEmpty(userId)) return RedirectToAction("LoginRegister", "Auth");

            var user = _context.Users.FirstOrDefault(u => u.Id == int.Parse(userId));
            if (user == null) return NotFound();

            ViewBag.Locales = new SelectList(new[]
            {
                new { Value = "tr-TR", Text = "Türkçe (tr-TR)" },
                new { Value = "en-US", Text = "English (en-US)" },
                new { Value = "de-DE", Text = "Deutsch (de-DE)" },
                new { Value = "fr-FR", Text = "Français (fr-FR)" }
            }, "Value", "Text", user.Locale);

            return View(user);
        }

        private static string Sha256(string input)
        {
            using var sha = System.Security.Cryptography.SHA256.Create();
            var bytes = sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(input));
            return Convert.ToHexString(bytes);

        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Edit(User model, IFormFile? profileImage)
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrEmpty(userId)) 
                return RedirectToAction("LoginRegister", "Auth");

            var user = _context.Users.FirstOrDefault(u => u.Id == int.Parse(userId));
            if (user == null) return NotFound();

            if (profileImage != null && profileImage.Length > 0)
            {
                var fileName = $"{Guid.NewGuid()}_{Path.GetFileName(profileImage.FileName)}";
                var uploadPath = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot", "images", "profiles");
                if (!Directory.Exists(uploadPath))
                    Directory.CreateDirectory(uploadPath);
                
                var filePath = Path.Combine(uploadPath, fileName);
                using (var stream = new FileStream(filePath, FileMode.Create))
                    profileImage.CopyTo(stream);
                user.ProfileImagePath = $"/images/profiles/{fileName}";
            }

            user.DisplayName = model.DisplayName;
            user.Locale = model.Locale;
            user.Theme = model.Theme;

            _context.Users.Update(user);
            _context.SaveChanges();

            Response.Cookies.Append("theme", user.Theme ?? "light", new CookieOptions 
            {
                Expires = DateTime.UtcNow.AddYears(1),
                HttpOnly = false
            });
            Response.Cookies.Append("locale", user.Locale ?? "tr-TR", new CookieOptions 
            {
                Expires = DateTime.UtcNow.AddYears(1),
                HttpOnly = false
            });

            HttpContext.Items["User"] =user;

            TempData["Message"] = "Profil başarıyla güncellendi!";
            return RedirectToAction("Index");
        }

        // 🔹 Toggle 2FA
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult ToggleTwoFactor(bool enable)
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrEmpty(userId)) return RedirectToAction("LoginRegister");

            var user = _context.Users.FirstOrDefault(u => u.Id == int.Parse(userId));
            if (user == null) return RedirectToAction("LoginRegister");

            if (enable)
            {
                return RedirectToAction("EnableTotp");
            }
            else
            {
                user.TwoFactorEnabled = false;
                user.TotpSecretKey = null;
                user.RecoveryCodesJson = null;
                _context.Users.Update(user);
                _context.SaveChanges();
                TempData["Message"] = "İki aşamalı doğrulama kapatıldı.";
                return RedirectToAction("Index");
            }
        }

        //  Adım 1: QR Göster
        [HttpGet]
        public IActionResult EnableTotp()
        {
            var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            var user = _context.Users.First(u => u.Id == userId);

            if (user.TwoFactorEnabled && !string.IsNullOrEmpty(user.TotpSecretKey))
            {
                var existingUri = $"otpauth://totp/MvcAuthApp:{user.Email}?secret={user.TotpSecretKey}&issuer=MvcAuthApp";
                ViewBag.Secret = user.TotpSecretKey;
                ViewBag.otpUri = existingUri;
                TempData["Message"] = "TOTP zaten etkin.";
                return View();
            }

            var secret = KeyGeneration.GenerateRandomKey(20);
            var base32Secret = Base32Encoding.ToString(secret);

            var plainCodes = Enumerable.Range(0, 10)
                .Select(_ => Guid.NewGuid().ToString("N")[..8].ToUpper())
                .ToList();

            HttpContext.Session.SetString("PENDING_TOTP_SECRET", base32Secret);
            HttpContext.Session.SetString("PENDING_RECOVERY_CODES", JsonSerializer.Serialize(plainCodes));

            var otpUri = $"otpauth://totp/MvcAuthApp:{user.Email}?secret={base32Secret}&issuer=MvcAuthApp";
            ViewBag.Secret = base32Secret;
            ViewBag.otpUri = otpUri;

            return View();
        }

        // Adım 2: Kod Doğrula
        [HttpGet]
        public IActionResult VerifyTotp() => View();

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult VerifyTotp(string code)
        {
            var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            var user = _context.Users.First(u => u.Id == userId);

            var pendingSecret = HttpContext.Session.GetString("PENDING_TOTP_SECRET");
            var pendingCodesJson = HttpContext.Session.GetString("PENDING_RECOVERY_CODES");

            if (string.IsNullOrEmpty(pendingSecret)|| string.IsNullOrEmpty(pendingCodesJson))
            {
                TempData["Error"] = "Kurulum oturumu bulunamadı.";
                return RedirectToAction("EnableTotp");
            }

            code = (code ?? "").Replace(" ", "").Trim();

            // Recovery code check
            var recoveryList = JsonSerializer.Deserialize<List<string>>(pendingCodesJson ?? "[]") ?? new List<string>();
            if (recoveryList.Any(rc => rc.Equals(code, StringComparison.OrdinalIgnoreCase)))
            {
                TempData["Error"] = "Recovery kodları kurulum sırasında kullanılamaz.";
                return View();
            }

            var totp = new Totp(Base32Encoding.ToBytes(pendingSecret), step: 30, totpSize: 6);
            var ok = totp.VerifyTotp(code, out _, new VerificationWindow(previous: 1, future: 1));

            if (!ok)
            {
                TempData["Error"] = "Geçersiz doğrulama kodu!";
                return View();
            }
            
            // Artık DB’ye yazabiliriz
            user.TotpSecretKey = pendingSecret;
            user.TwoFactorEnabled = true;
            user.TotpActivatedAt = DateTime.UtcNow;
           var plainCodes = JsonSerializer.Deserialize<List<string>>(pendingCodesJson ?? "[]") ?? new List<string>();
            var hashedCodes = plainCodes
                .Select(c => Sha256(c.Replace("-", "").Trim().ToUpperInvariant()))
                .ToList();
            user.RecoveryCodesJson = JsonSerializer.Serialize(hashedCodes);
            _context.Users.Update(user);
            _context.SaveChanges();

            TempData["ShowCodesOnce"] = true;
            TempData["PlainCodesJson"] = JsonSerializer.Serialize(plainCodes);

            HttpContext.Session.Remove("PENDING_TOTP_SECRET");
            HttpContext.Session.Remove("PENDING_RECOVERY_CODES");
            return RedirectToAction("RecoveryCodes");
        }

        // Adım 3: Recovery Kodları Göster
        [HttpGet]
        public IActionResult RecoveryCodes()
        {
            var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            var user = _context.Users.First(u => u.Id == userId);

            if (!user.TwoFactorEnabled || string.IsNullOrEmpty(user.TotpSecretKey))
            {
                TempData["Error"] = "Önce TOTP kurmalısınız.";
                return RedirectToAction("Index");
            }

            if (TempData.ContainsKey("ShowCodesOnce") && TempData["PlainCodesJson"] is string plainJson && !string.IsNullOrEmpty(plainJson))
            {
                var plain = JsonSerializer.Deserialize<List<string>>(plainJson) ?? new List<string>();
                ViewBag.RecoveryCodes = plain;
                return View();
            }
            else
            {
                ViewBag.RecoveryCodes = null;
                TempData["Info"] = "Recovery kodlarını yalnızca ilk kurulumda görebilirsiniz. Yeni set üretmek için butona basın.";
                return View();
            }
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult GenerateNewRecoveryCodes()
        {
            var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            var user = _context.Users.First(u => u.Id == userId);

            if (!user.TwoFactorEnabled || string.IsNullOrEmpty(user.TotpSecretKey))
            {
                TempData["Error"] = "Önce TOTP kurmalısınız.";
                return RedirectToAction("Index");
            }

            var plainCodes = Enumerable.Range(0, 10)
                .Select(_ => Guid.NewGuid().ToString("N")[..8].ToUpper())
                .ToList();

            var hashedCodes = plainCodes
                .Select(code => Sha256(code))
                .ToList();    

            user.RecoveryCodesJson = JsonSerializer.Serialize(hashedCodes);
            _context.Users.Update(user);
            _context.SaveChanges();

            TempData["Message"] = "Yeni recovery kodlar üretildi.";
            ViewBag.RecoveryCodes = plainCodes;
            return View("RecoveryCodes");
        }

        //aktif oturumları listele
        [HttpGet]
        public IActionResult Sessions()
        {
            var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            var sessions = _context.UserSessions
                .Where(s => s.UserId == userId && s.IsActive)
                .OrderByDescending(s => s.CreatedAt)
                .ToList();
            
            return View(sessions);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult EndSession(int sessionId)
        {
            var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            var session = _context.UserSessions.FirstOrDefault(s => s.Id == sessionId && s.UserId == userId);
            if (session != null)
            {
                session.IsActive = false;
                _context.SaveChanges();
                TempData["Message"] = "Oturum sonlandırıldı.";
            }
            return RedirectToAction("Sessions");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult EndAllSessions()
        {
            var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
            var sessions = _context.UserSessions.Where(s => s.UserId == userId && s.IsActive).ToList();
            foreach (var s in sessions) s.IsActive = false;

            _context.SaveChanges();
            TempData["Message"] = "Tüm oturumlar kapatıldı.";
            return RedirectToAction("Sessions");

        }
    }
}