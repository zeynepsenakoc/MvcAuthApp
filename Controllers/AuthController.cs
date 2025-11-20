using BCryptNet = BCrypt.Net.BCrypt;
using Microsoft.AspNetCore.Mvc;
using MvcAuthApp.Data;
using MvcAuthApp.Models;
using MvcAuthApp.Services;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.RateLimiting;
using Serilog;
using System.Security.Cryptography;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.AspNetCore.Authorization;
using System.Text;
using OtpNet;
using System.Text.Json;
using Microsoft.Extensions.Localization;
using MvcAuthApp.Resources;
using Microsoft.EntityFrameworkCore;

namespace MvcAuthApp.Controllers
{
    public class AuthController : Controller
    {
        private readonly ApplicationDbContext _context;
        private readonly RiskEngineService _riskEngine;
        private readonly EmailService _emailService;
        private readonly ReCaptchaService _captcha;
        private readonly IStringLocalizer<SharedResource> _localizer;
        private readonly IGeoIPService _geo;
        private readonly IClientIpResolver _ipResolver;

        private static string Sha256(string input)
        {
            using var sha = SHA256.Create();
            var bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(input));
            return Convert.ToHexString(bytes); // AABBCC... (uppercase hex)
        }

        private bool RecentCaptchaAbuse(string? ip)
        {
            if (string.IsNullOrWhiteSpace(ip)) return false;


            var failCount = _context.SecurityLogs
                .Count(l => l.IpAddress == ip
                && l.EventType == "Captcha_Failed"
                && l.CreatedAt > DateTime.UtcNow.AddMinutes(-5));
            return failCount >= 3;
        }

        private bool NeedCaptchaFor(User user, string? ip)
        {
            if (user.FailedLoginAttempts >= 3) return true;
            if (RecentCaptchaAbuse(ip)) return true;
            return false;
        }
        //eknda göstereceğimiz kodları üretirr
        //Db ise sha256 haslerini şifre ile  (tire/boşluksuz normalleştirilmiş halin hash'i) yazarız.
        private static (List<string> plainCodes, List<string> hashedCodes) GenerateAndHashRecoveryCodes(int count = 10)
        {
            var plain = new List<string>();
            var hashed = new List<string>();

            using var rng = RandomNumberGenerator.Create();
            for (int i = 0; i < count; i++)
            {
                var bytes = new byte[4];
                rng.GetBytes(bytes);
                var hex = BitConverter.ToString(bytes).Replace("-", "").ToUpperInvariant();

                var display = $"{hex.Substring(0, 4)}-{hex.Substring(4, 4)}";
                plain.Add(display);
                
                // veritabanına hash olarak kaydedilecek normalize hal
                var normalized = hex;
                hashed.Add(Sha256(normalized));
            }
            return (plain, hashed);
        }
        
        // JSON → List<string> (hash listesi)
        private static List<string> ParseRecoveryHashList(string? json)
        {
            if (string.IsNullOrWhiteSpace(json)) return new List<string>();
            try { return JsonSerializer.Deserialize<List<string>>(json) ?? new List<string>(); }
            catch { return new List<string>(); }
        }

        // Kullanıcının girdiği recovery kod doğruysa tek kullanımlık tüket
        private async Task<bool> TryConsumeRecoveryCode(User user, string inputCode)
        {
            // Normalize: boşluk, tire sil; HEX upper
            var normalized = (inputCode ?? "")
                .Replace(" ", "")
                .Replace("-", "")
                .Trim()
                .ToUpperInvariant();

            if (normalized.Length == 0) return false;

            var targetHash = Sha256(normalized);
            var list = ParseRecoveryHashList(user.RecoveryCodesJson);
            if (list.Count == 0) return false;

            Console.WriteLine("---- DEBUG RECOVERY ----");
            Console.WriteLine($"Input: {inputCode}");
            Console.WriteLine($"Normalized: {normalized}");
            Console.WriteLine($"TargetHash: {targetHash}");
            Console.WriteLine("Stored Hashes:");
            foreach (var h in list) Console.WriteLine($"  {h}");
            Console.WriteLine("------------------------");

            var idx = list.FindIndex(h => string.Equals(h, targetHash, StringComparison.Ordinal));
            if (idx >= 0)
            {
                list.RemoveAt(idx);
                user.RecoveryCodesJson = JsonSerializer.Serialize(list);
                _context.Users.Update(user);
                _context.SaveChanges();
                await AddSecurityLog("RecoveryCode_Used", user.Username, $"Kod tüketildi: {inputCode}");
                return true;
            }
            return false;
        } 
        public AuthController(ApplicationDbContext context, EmailService emailService, ReCaptchaService captcha, RiskEngineService riskEngine, IStringLocalizer<SharedResource> localizer, IGeoIPService geo, IClientIpResolver ipResolver)
        {
            _context = context;
            _emailService = emailService;
            _captcha = captcha;
            _riskEngine = riskEngine;
            _localizer = localizer;
            _geo = geo;
            _ipResolver = ipResolver;
        }

        private static string GenerateSecureToken(int byteLen  =32)
        {
            var bytes = RandomNumberGenerator.GetBytes(byteLen);
            return  WebEncoders.Base64UrlEncode(bytes); // URL-safe, '=' karakteri içermez
        }

        private string NormalizeFingerprint(string? ua)
        {
            if (string.IsNullOrEmpty(ua)) return "";

            ua = ua.ToLower();

            bool isMac = ua.Contains("mac os") || ua.Contains("macintosh");
            bool isWin = ua.Contains("windows");
            bool isLinux = ua.Contains("linux");

            bool isSafari = ua.Contains("safari") && !ua.Contains("chrome");
            bool isChrome = ua.Contains("chrome");
            bool isFirefox = ua.Contains("firefox");

            string os = isMac ? "macos" :
                        isWin ? "windows" :
                        isLinux ? "linux" : "other";

            string browser = isSafari ? "safari" :
                            isChrome ? "chrome" :
                            isFirefox ? "firefox" : "other";

            return $"{os}-{browser}";
        }

       

        //girilen recovery kod doğruysa tek kullanımlık olarak üret

        private async Task AddSecurityLog(string eventType, string username, string? details = null)
        {
            var ip = await _ipResolver.GetClientIpAsync(HttpContext); 

            var log = new SecurityLog
            {
                EventType = eventType,
                Username = username,
                IpAddress = ip,
                Details = details,
                CreatedAt = DateTime.UtcNow
            };

            _context.SecurityLogs.Add(log);
            await _context.SaveChangesAsync();

            // Serilog'a da yaz
            Log.Information("[SEC] {Event} user={User} ip={IP} details={Details}", eventType, username, ip, details);
        }

        [EnableRateLimiting("LoginPolicy")]
        [HttpGet]
        [AllowAnonymous]
        public IActionResult CheckUsername(string username)
        {
            if (string.IsNullOrWhiteSpace(username))
            {
                return Json(new { available = false, message = "Geçersiz kullanıcı adı." });
            }
            
            // Regex ile format kontrolü
            var regex = new Regex("^[a-zA-Z0-9._-]{3,20}$");
            if (!regex.IsMatch(username))
            {
                return Json(new { available = false, message = "Geçersiz kullanıcı adı." });
            }
            
            bool exists = _context.Users.Any(u => u.Username.ToLower() == username.ToLower());
            return Json(new
            {
                available = !exists,
                message = exists ? "Bu kullanıcı adı zaten alınmış." : ""
            });
        }

        [EnableRateLimiting("LoginPolicy")]
        [HttpGet]
        [AllowAnonymous]
        public IActionResult CheckEmail(string email)
        {
            email = email.Trim();

            if (string.IsNullOrWhiteSpace(email))
                return Json(new { available = false, message = "Email boş olamaz." });

            var emailFormatOk = Regex.IsMatch(email, @"^[^@\s]+@[^@\s]+\.[^@\s]+$");
            if (!emailFormatOk)
                return Json(new { available = false, message = "Geçerli bir email giriniz." });

            bool exists = _context.Users.Any(u => u.Email.ToLower() == email.ToLower());
            return Json(new 
            { 
                available = !exists,
                message = exists ? "Bu email zaten kayıtlı." : ""
            });
        }

        [HttpGet]
        public IActionResult LoginRegister()
        {
            if (Request.Query.ContainsKey("rateLimit"))
            {
                TempData["Error"] = "Çok fazla deneme yaptınız. Lütfen 30 saniye bekleyin.";
                TempData["ActiveTab"] = "login";
            }

            return View(new AuthRegisterViewModel());
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Register(AuthRegisterViewModel model)
        {
            var captchaToken = Request.Form["g-recaptcha-response"].FirstOrDefault();
            var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString();

            if (string.IsNullOrEmpty(captchaToken))
            {
                return Json(new { success = false, message = "Robot doğrulamasını yapmanız gerekiyor.", resetCaptcha = true });
            }

            var isHuman = await _captcha.VerifyAsync(captchaToken, remoteIp);
            if(!isHuman)
            {   //log kaydı
                await AddSecurityLog("Captcha_Failed", model.Username ?? "Anonim", $"Captcha doğrulanamadı. IP:{remoteIp}");
                var failCount = _context.SecurityLogs
                    .Count(l => l.IpAddress == remoteIp
                             && l.EventType == "Captcha_Failed"
                             && l.CreatedAt > DateTime.UtcNow.AddMinutes(-5));
                
                if (failCount > 5)
                {
                    return Json(new
                    {
                        success = false,
                        message = "Çok fazla başarısız captcha denemesi. Lütfen 5 dakika bekleyin.",
                        resetCaptcha = true
                    });
                        
                }
                return Json(new { success = false, message = "Robot doğrulamasını geçemediniz.", resetCaptcha = true }); 
            }

            // Boş kontrolü 
            if (string.IsNullOrWhiteSpace(model.Username) || string.IsNullOrWhiteSpace(model.Password) || string.IsNullOrWhiteSpace(model.Email))
            {
                return Json(new { success = false, message = "Kullanıcı Adı, Email veya Şifre boş olamaz.", resetCaptcha = true });
            }

            var Username = model.Username.Trim();
            var Email = model.Email.Trim();
            var Password = model.Password.Trim();

            
            //kullanıcı adı kuralları
            if (Username.Length < 3 || Username.Length > 20 || !Regex.IsMatch(Username, "^[a-zA-Z0-9._-]{3,20}$"))
            {
                return Json(new { success = false, message = "Kullanıcı adı geçersiz. (3-20 karakter, harf/rakam/._-)" });
            }

            if(!Regex.IsMatch(Email, @"^[^@\s]+@[^@\s]+\.[^@\s]+$"))
            {
                return Json(new { success = false, message = "Geçerli bir email giriniz." });
            }
            

            if(_context.Users.Any(u => u.Email.ToLower() == Email.ToLower()))
            {
                return Json(new { success = false, message = "Bu email zaten kayıtlı." });
            }

            if(!Regex.IsMatch(Username, "^[a-zA-Z0-9._-]{3,20}$"))
            {
                return Json(new { 
                    success = false, 
                    message = "Kullanıcı adı yalnızca harf, rakam, nokta, alt çizgi(_) ve tire(-) içerebilir.", 
                    resetCaptcha = true 
                    });
            }

            if (_context.Users.Any(u => u.Username.ToLower() == Username.ToLower()))
            {
                return Json(new { success = false, message = "Bu kullanıcı adı zaten alınmış." });
            }

            if (Password.Length < 8 || 
                !Password.Any(char.IsUpper) ||
                !Password.Any(char.IsLower) ||
                !Password.Any(char.IsDigit) ||
                !Password.Any(ch => "!@#$%^&*().".Contains(ch)))
            {
                return Json(new { success = false, message = "Şifre en az 8 karakter, büyük/küçük harf, rakam ve özel karakter içermeli." });
            }

            var passwordLower = Password.ToLower();
            if (passwordLower.Contains(Username.ToLower()) || passwordLower.Contains(Email.ToLower()))
            {
                return Json(new { success = false, message = "Şifre kullanıcı adı veya email adresini içeremez." });   
            }
            //email doğrulama tokeni oluşturduk ve süresi ekledim
            var emailToken =GenerateSecureToken();
            var expiration = DateTime.UtcNow.AddHours(24); //24 saat geçerli

            var user = new User
            {
                Username = Username,
                Email = Email,
                PasswordHash = BCryptNet.HashPassword(Password),
                EmailConfirmed = false,
                EmailConfirmationToken = emailToken,
                EmailConfirmationExpiration = expiration
                
            };

            _context.Users.Add(user);
            _context.SaveChanges();


            //email doğrulama linki oluşturma
            var baseUrl = $"{Request.Scheme}://{Request.Host}";
            var confirmLink = $"{baseUrl}/Auth/ConfirmEmail?token={emailToken}";

            await _emailService.SendLocalizedEmailAsync(
                user,
                "EmailConfirmSubject",
                "EmailConfirmBody",
                user.Username,
                confirmLink,
                expiration.ToLocalTime().ToString("dd.MM.yyyy HH:mm")
            );
                
            await AddSecurityLog("Register_Success", user.Username, $"Yeni kullanıcı kaydı. IP:{remoteIp}");

            
            return Json(new
            {
                success = true,
                message = "Kayıt başarılı! Lütfen emailinizi doğrulayın.",
                redirectUrl = Url.Action("LoginRegister", "Auth"),
                confirmLink // debug/dev için → production’da kaldırabilirim
            });
        }

        [EnableRateLimiting("LoginPolicy")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> Login(string Username, string Password, bool RememberMe, string deviceFingerprint = "")
        {   
            string genericError = "Kullanıcı adı veya şifre hatalı.";
            Username = (Username ?? "").Trim();
            Password = (Password ?? "").Trim();

            // 🌍 REAL CLIENT IP — proxy/VPN manipülasyonuna karşı gerçek IP
            var realIp = await _ipResolver.GetClientIpAsync(HttpContext);
            Console.WriteLine($"🌍 REAL CLIENT IP (Resolver) = {realIp}");

           
            var user = _context.Users.FirstOrDefault(u =>
                u.Username.ToLower() == Username.ToLower() ||
                u.Email.ToLower() == Username.ToLower());
            Log.Warning("🧠 [DEBUG] Found user Id={Id}, Username={U}, Email={E}", user?.Id, user?.Username, user?.Email);

            if (user != null && user.LockoutEnd.HasValue && user.LockoutEnd <= DateTime.UtcNow)
            {
                user.FailedLoginAttempts = 0;
                user.LockoutEnd = null;
                _context.Users.Update(user);
                _context.SaveChanges();
            }

            // hesap kilitli mi
            if (user != null && user.LockoutEnd.HasValue && user.LockoutEnd > DateTime.UtcNow)
            {
                await AddSecurityLog("Login_Lockout", user.Username, $"Kilitli hesap ile giriş denemesi. Kilit bitiş: {user.LockoutEnd}");
                var kalan = (int)(user.LockoutEnd.Value - DateTime.UtcNow).TotalSeconds;
                return Json(new
                {
                    success = false,
                    lockout = true,
                    seconds = kalan,
                    message = "Hesabınız geçici olarak kilitlendi."
                });
            }
            //şifre kontrolü
            bool passwordMatches = false;
            if (user != null && !string.IsNullOrEmpty(user.PasswordHash))
            {
                passwordMatches = BCryptNet.Verify(Password, user.PasswordHash);
            }
            
            else if (user == null)
            {
                // fake limiting
                BCryptNet.Verify(Password, BCryptNet.HashPassword("fake_pass"));
            }

            // sifre yanlış veya kullanıcı yoksa direkt generik hata koy
            if (user == null || !passwordMatches)
            {
                // Başarısız giriş log
                if (user != null)
                {
                    user.FailedLoginAttempts++;
                    // Lockout logic 
                    if (user.FailedLoginAttempts >= 3 && user.FailedLoginAttempts < 5)
                        user.LockoutEnd = DateTime.UtcNow.AddMinutes(1);
                    else if (user.FailedLoginAttempts >= 5 && user.FailedLoginAttempts < 7)
                        user.LockoutEnd = DateTime.UtcNow.AddMinutes(5);
                    else if (user.FailedLoginAttempts >= 7 && user.FailedLoginAttempts < 9)
                         user.LockoutEnd = DateTime.UtcNow.AddMinutes(15);
                    else if (user.FailedLoginAttempts == 9)
                         user.LockoutEnd = DateTime.UtcNow.AddMinutes(30);
                    else if (user.FailedLoginAttempts >= 10)
                    {
                        int minutes = (int)Math.Pow(2, user.FailedLoginAttempts - 10);
                        if (minutes > 60) minutes = 60;
                        user.LockoutEnd = DateTime.UtcNow.AddMinutes(minutes);
                    }

                    _context.Users.Update(user);
                    _context.SaveChanges();

                    Log.Warning("Başarısız giriş. Kullanıcı: {Username}, Deneme: {Attempts}, LockoutEnd: {LockoutEnd}", 
                        user.Username, user.FailedLoginAttempts, user.LockoutEnd);

                    //securitylog kaydı
                    await AddSecurityLog("Login_Failed", user.Username, "Yanlış Şifre");
                }
                else
                {
                    //username email yoksa bile logla
                    await AddSecurityLog("Login_Failed", Username, "Kullanıcı bulunamadı");
                }

                return Json(new
                {
                    success = false,
                    message = genericError
                });
                
            }
            
            // RISK ENGINE BAŞLANGIÇ

            var userAgent = HttpContext.Request.Headers["User-Agent"].ToString();
            // 128-bit FingerprintJS ID’si (view’dan geliyor)
            var finalFingerprint = !string.IsNullOrWhiteSpace(deviceFingerprint)
                ? deviceFingerprint
                : NormalizeFingerprint(userAgent); // fallback (çok nadir)

            var risk = await _riskEngine.Evaluate(user, realIp, userAgent, finalFingerprint);

            // Log kaydı
            await AddSecurityLog("Risk_Evaluated", user.Username,
                $"Score={risk.Score}, Type={risk.RiskType}");

            // 1) HIGH RISK — tamamen engelle
            if (risk.Block)
            {
                await AddSecurityLog("Login_Blocked_By_RiskEngine", user.Username,
                    $"RiskScore={risk.Score}, Type={risk.RiskType}");

                return Json(new
                {
                    success = false,
                    message = _localizer["RiskHighBlockMessage"].Value
                });
            }

            // 2) MFA ZORUNLU — kullanıcı MFA kapalı olsa bile
            if (risk.ForceMfa && !user.TwoFactorEnabled)
            {
                await AddSecurityLog("Risk_MFA_Forced", user.Username,
                    $"RiskScore={risk.Score}, Type={risk.RiskType}");

                // 6 haneli kod üret
                string code = new Random().Next(100000, 999999).ToString();
                user.TwoFactorCode = code;
                user.TwoFactorExpiry = DateTime.UtcNow.AddMinutes(5);
                _context.Users.Update(user);
                _context.SaveChanges();
                
                // E-posta gönder
                try
                {
                    await _emailService.SendLocalizedEmailAsync(
                        user,
                        "TwoFactorSubject",
                        "TwoFactorBody",
                        user.Username,
                        code
                    );
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "❌ [2FA] Kod gönderilemedi (VPN / SMTP engeli)");

                    return Json(new
                    {
                        success = false,
                        block = true,
                        riskType = "SmtpTimeout",
                        message = "Doğrulama kodu gönderilemedi. VPN kapatıp tekrar deneyin.",
                        resetCaptcha = true
                    });
                }

                // Session bilgisi
                HttpContext.Session.SetInt32("2FA_UserId", user.Id);
                HttpContext.Session.SetString("2FA_RememberMe", RememberMe ? "1" : "0");

                return Json(new
                {
                    success = false,
                    forceMfa = true,
                    twoFactorRequired = true,
                    redirectUrl = Url.Action("Verify2FA", "Auth"),
                    message = _localizer["RiskMfaRequiredMessage"].Value
                });
            }
            //şifre doğruysa captcha gerekli mi?
            if (NeedCaptchaFor(user, realIp))
            {
                var captchaToken = Request.Form["g-recaptcha-response"].FirstOrDefault();
                if (string.IsNullOrEmpty(captchaToken))
                {
                    return Json(new { success = false, message = "Captcha doğrulaması gerekli.", resetCaptcha = true });
                }
                
                var isHuman = await _captcha.VerifyAsync(captchaToken, realIp);
                if (!isHuman)
                {
                    await AddSecurityLog("Captcha_Failed", user.Username, $"Captcha doğrulanamadı. IP:{realIp}");
                    return Json(new { success = false, message = "Robot doğrulamasını geçemediniz.", resetCaptcha = true });
                }
            }
            
            
            // Şimdi email doğrulaması yapılıYO
            if (!user.EmailConfirmed)
            {
                await AddSecurityLog("Login_Blocked", user.Username, "Email doğrulanmamış");
                TempData["Email"] = user.Email; // Tekrar gönder butonunda kullanılabilsin diye 
                return Json(new
                {
                    success = false,
                    message = "Lütfen önce email adresinizi doğrulayınız."
                });
            }

            //2FA açık mı?
            if (user.TwoFactorEnabled)
            {
                await AddSecurityLog("Login_2FA_Required", user.Username, "2FA doğrulaması istendi");
                //eger totp varsa qr tabanlı doğrulama
                if(!string.IsNullOrEmpty(user.TotpSecretKey))
                {
                    HttpContext.Session.SetInt32("2FA_UserId", user.Id);
                    HttpContext.Session.SetString("2FA_RememberMe", RememberMe ? "1" : "0");

                    return Json(new
                    {
                        success = false,
                        twoFactorRequired = true,
                        redirectUrl = Url.Action("VerifyTotp", "Auth")
                    });
                }
                //6 haneli kod üret
                string code = new Random().Next(100000, 999999).ToString();

                user.TwoFactorCode = code;
                user.TwoFactorExpiry = DateTime.UtcNow.AddMinutes(5);
                _context.Users.Update(user);
                _context.SaveChanges();

                try
                {

                    await _emailService.SendLocalizedEmailAsync(
                        user,
                        "TwoFactorSubject",
                        "TwoFactorBody",
                        user.Username,
                        code
                    );
                }
                catch (Exception ex)
                {
                    Log.Error(ex, "❌ [2FA RESEND] SMTP timeout (VPN engeli)");
                    TempData["Error"] = "Kod gönderilemedi. VPN kullanıyorsanız kapatıp tekrar deneyin.";
                    return RedirectToAction("Verify2FA");
                }               
                //2FA için geçerli state
                HttpContext.Session.SetInt32("2FA_UserId", user.Id);
                HttpContext.Session.SetString("2FA_RememberMe", RememberMe ? "1" : "0");

                   return Json(new
                {
                    success = false,
                    twoFactorRequired =true,
                    redirectUrl = Url.Action("Verify2FA", "Auth")
                });
            }

            await AddSecurityLog("Login_Success", user.Username, "Başarılı giriş");
            // GEO & DEVICE UPDATE — FORCE SAVE FIX
            try
            {
                // Zaten ipify.org’dan alınan doğru IP’yi kullanıyoruz
                string? ipAddress = realIp; // Zaten resolver'dan geldi
                Log.Information("🌍 [GEO UPDATE] IP adresi kullanılacak: {IP}", ipAddress);

                Log.Information("🌍 [DEBUG] Geo lookup başlıyor. IP={Ip}", ipAddress);
                var geo = await _geo.LookupAsync(realIp ?? "");
                Log.Information("🌍 [DEBUG] Geo lookup sonucu = {@Geo}", geo);

                var rawUa = HttpContext.Request.Headers["User-Agent"].ToString();
               
                user.LastKnownDevice = finalFingerprint; // 128-bit gerçek ID kaydediliyor!
                user.LastKnownIp = realIp ?? "unknown";
                user.LastKnownCountry = geo.Country ?? "Unknown";
                user.LastKnownLatitude = geo.Latitude;
                user.LastKnownLongitude = geo.Longitude;
                user.LastLoginAt = DateTime.UtcNow;

                _context.Entry(user).State = EntityState.Detached;
                _context.Users.Attach(user);
                _context.Entry(user).State = EntityState.Modified;

                var affected = await _context.SaveChangesAsync();
                Log.Information("✅ [GeoIP] Güncelleme kaydedildi ({Count} alan). IP={IP}, Ülke={Country}",
                    affected, ipAddress, user.LastKnownCountry);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "❌ [GeoIP] GEO update başarısız");
            }

            var newSessionId = Guid.NewGuid().ToString();
            _context.UserSessions.Add(new UserSession
            {
                SessionId = newSessionId,
                UserId = user.Id,
                CreatedAt = DateTime.UtcNow,
                IsActive = true
            });
            _context.SaveChanges();

            var claims = new List<Claim> 
            { 
                new Claim(ClaimTypes.Name, user.Username),
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim("SessionId", newSessionId),
                new Claim(ClaimTypes.Role, user.Role ?? "User") 
            };
            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(identity));

            return Json(new
            {
                success = true,
                redirectUrl = Url.Action("SecretPage", "Home")
            });
        }
    
           
        [HttpPost]
        [ValidateAntiForgeryToken] 
        public async Task<IActionResult> Logout()
        {
            var sessionId = User.FindFirst("SessionId")?.Value;

            if (!string.IsNullOrEmpty(sessionId))
            {
                var session = _context.UserSessions
                    .FirstOrDefault(s => s.SessionId == sessionId && s.IsActive);

                if (session != null)
                {
                    session.IsActive = false;
                    _context.SaveChanges();
                }
            }

            //securitylog kaydı
            await AddSecurityLog("Logout", User.Identity?.Name ?? "Anonim", "Kullanıcı çıkış yaptı");

            await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            HttpContext.Session.Clear();

            return RedirectToAction("LoginRegister", "Auth");
        }

        [Authorize]
        [HttpGet]
        public IActionResult ChangePassword()
        {
            return View(new ChangePasswordViewModel());
        }

        [Authorize]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ChangePassword(ChangePasswordViewModel model)
        {
            if (!ModelState.IsValid)
            {
                TempData["Error"] = "Lütfe tüm lanları doğru doldurun.";
                return View(model);
            }

            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if(userId == null)
            {
                TempData["Error"] = "Kullanıcı oturumu bulunamadı.";
                return RedirectToAction("LoginRegister");
            }

            var user = _context.Users.FirstOrDefault(u => u.Id == int.Parse(userId));
            if (user == null)
            {
                TempData["Error"] = "Kullanıcı bulunamadı.";
                return RedirectToAction("LoginRegister");
            }

            //mevcut sifreyi doğrula
            if (!BCryptNet.Verify(model.CurrentPassword, user.PasswordHash))
            {
                TempData["Error"] = "Mevcut şifreniz hatalı.";
                await AddSecurityLog("PasswordChange_Failed", user.Username, "Mevcut şifre yanlış girildi.");
                return View(model);
            }

            // yeni şifre kuralları
            if (model.NewPassword.Length < 8 ||
                !model.NewPassword.Any(char.IsUpper) ||
                !model.NewPassword.Any(char.IsLower) ||
                !model.NewPassword.Any(char.IsDigit) ||
                !model.NewPassword.Any(ch => "!@#$%^&*().".Contains(ch)))
            {
                TempData["Error"] = "Yeni şifre en az 8 karakter uzunluğunda olmalı ve büyük/küçük harf, rakam, özel karakter içermelidir.";
                return View(model);
            }

            //aynı şifreyle değiştirme engeli
            if (BCryptNet.Verify(model.NewPassword, user.PasswordHash))
            {
                TempData["Error"] = "Yeni şifre mevcut şifreyle aynı olamaz.";
                return View(model);
            }

            //son 3 şifreyle aynı mı kontrol et
            var lastPasswords = _context.PasswordHistories
                .Where(p => p.UserId == user.Id)
                .OrderByDescending(p => p.ChangedAt)
                .Take(3)
                .ToList();
            
            foreach (var old in lastPasswords)
            {
                if (BCryptNet.Verify(model.NewPassword, old.PasswordHash))
                {
                    TempData["Error"] = "Yeni şifre son 3 şifrenizden biriyle aynı olamaz.";
                    await AddSecurityLog("PasswordChange_Failed", user.Username, "Yeni şifre eski şifrelerden biriyle aynı olamaz");
                    return View(model);
                }
            }

            //eski şifreyi passwordhiistorye kaydet
            _context.PasswordHistories.Add(new PasswordHistory
            {
                UserId = user.Id,
                PasswordHash = user.PasswordHash,
                ChangedAt = DateTime.UtcNow
            });

            //kullanıcı şifresini güncellioz
            user.PasswordHash = BCryptNet.HashPassword(model.NewPassword);
            _context.Users.Update(user);
            _context.SaveChanges();

            await AddSecurityLog("PasswordChange_Success", user.Username, "Şifre başarıyla değiştirildi.");
            TempData["Message"] = "Şifreniz başarıyla güncellendi.";

            return RedirectToAction("ChangePassword");
        }

        [HttpGet]
        public IActionResult ForgotPassword()
        {
            return View(); // Views/Auth/ForgotPassword.cshtml görüntüleniyo burada 
        }
        
        //sifremi unuttumm
        [EnableRateLimiting("LoginPolicy")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task <IActionResult> ForgotPassword(string Email)
        {
            //captcha kontrolü
            var captchaToken = Request.Form["g-recaptcha-response"].FirstOrDefault();
            if (string.IsNullOrEmpty(captchaToken))
            {
                TempData["Error"] = "Robot doğrulamasını yapmanız gerekiyor.";
                return View("ForgotPassword");
            }

            var remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString();
            var isHuman = await _captcha.VerifyAsync(captchaToken, remoteIp);
            if (!isHuman)
            {
                TempData["Error"] = "Robot doğrulamasını geçemediniz.";
                await AddSecurityLog("Captcha_Failed", Email ?? "Anonim", $"ForgotPassword Captcha başarısız. IP:{remoteIp}");

                var failCount = _context.SecurityLogs
                    .Count(l => l.IpAddress ==remoteIp
                             && l.EventType == "Captcha_Failed"
                             && l.CreatedAt > DateTime.UtcNow.AddMinutes(-5));
                
                if (failCount > 5)
                {
                    TempData["Error"] = "Çok fazla başarısız captcha denemesi. Lütfen 5 dakika bekleyin.";
                }
                return View("ForgotPassword");
            }
            if(string.IsNullOrWhiteSpace(Email))
            {
                TempData["Error"] = "Lütfen Email adresini girin.";
                await AddSecurityLog("PasswordReset_Failed", "Anonim", $"Boş email girildi. IP:{remoteIp}");
                return View("ForgotPassword");
            }
        var emailNorm = Email.Trim().ToLowerInvariant();
        var user = _context.Users.FirstOrDefault(u => u.Email.ToLower() == emailNorm);
        if (user == null)
        {
            await AddSecurityLog("PasswordReset_Requested", "Anonim", $"Talep alındı. IP:{remoteIp}");
            TempData["Message"] = "Eğer bu e-posta adresi kayıtlıysa, şifre sıfırlama bağlantısı gönderildi.";
            return RedirectToAction("ForgotPassword");
        }
        var activeTokens = _context.PasswordResetTokens
            .Where(t => t.UserId == user.Id && !t.IsUsed && t.Expiration > DateTime.UtcNow)
            .ToList();
        foreach (var t in activeTokens) t.IsUsed = true;
        _context.SaveChanges();

        //token oluşturma kısmı
        var token = Guid.NewGuid().ToString();
        var resetToken = new PasswordResetToken
        {
            UserId = user.Id,
            Token = token,
            Expiration = DateTime.UtcNow.AddMinutes(15), //15 dk geçerli olacak sadece
            IsUsed = false
        };
        _context.PasswordResetTokens.Add(resetToken);
        _context.SaveChanges();
        
        // Base URL + token (absolute link)
        var baseUrl = $"{Request.Scheme}://{Request.Host}";
        var resetLink = $"{baseUrl}/Auth/ResetPassword?token={token}";
        
        //kullanıcıya mail gönder
       
        await _emailService.SendLocalizedEmailAsync(
            user,
            "PasswordResetSubject",
            "PasswordResetBody",
            user.Username,
            resetLink,
            resetToken.Expiration.ToLocalTime().ToString("dd.MM.yyyy HH:mm")
        );
        await AddSecurityLog("PasswordReset_Requested", user.Username, $"Şifre sıfırlama talebi işlendi. IP:{remoteIp}");
        Log.Information("Password reset e-postası gönderildi. UserId:{UserId}", user.Id);

        TempData["Message"] = "Şifre sıfırlama linkiniz e-posta adresinize gönderildi.";
        return RedirectToAction("ForgotPassword");         
        
        }
        

        // şifre sıfırlama
        [HttpGet]
        public IActionResult ResetPassword(string token)
        {
            if (string.IsNullOrEmpty(token))
            {
                TempData["Error"] = "Geçersiz token!";
                return RedirectToAction("LoginRegister");
            }

            var resetToken = _context.PasswordResetTokens.FirstOrDefault(t => t.Token == token);

            if (resetToken == null || resetToken.IsUsed || resetToken.Expiration < DateTime.UtcNow)
            {
                TempData["Error"] = "Token geçersiz veya süresi dolmuş.";
                return RedirectToAction("LoginRegister");
            }

            ViewBag.Token = token; 
            return View("ResetPassword"); // artık view çağıracak
        }
        
        // şifre sıfırlama post kısmı
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ResetPassword(string token, string newPassword, string confirmPassword)
        {
            if (string.IsNullOrWhiteSpace(newPassword) || string.IsNullOrWhiteSpace(confirmPassword))
            {
                TempData["Error"] = "Lütfen şifre alanlarını doldurun.";
                await AddSecurityLog("PasswordReset_Failed", "Anonim", "Boş şifre alanı girildi");
                return RedirectToAction("ResetPassword", new { token });
            }

            if (newPassword != confirmPassword)
            {
                TempData["Error"] = "Şifreler eşleşmiyor!";
                await AddSecurityLog("PasswordReset_Failed", "Anonim", "Şifreler eşleşmedi");
                return RedirectToAction("ResetPassword", new { token });
            }

            var resetToken = _context.PasswordResetTokens.FirstOrDefault(t => t.Token == token);

            if (resetToken == null || resetToken.IsUsed || resetToken.Expiration < DateTime.UtcNow)
            {
                TempData["Error"] = "Token geçersiz veya süresi dolmuş.";
                await AddSecurityLog("PasswordReset_Failed", "Anonim", "Geçersiz veya süresi dolmuş token");
                return RedirectToAction("LoginRegister");
            }

            var user = _context.Users.FirstOrDefault(u => u.Id == resetToken.UserId);
            if(user == null)
            {
                TempData["Error"] = "Kullanıcı bulunamadı.";
                await AddSecurityLog("PasswordReset_Failed", "Anonim", "Token UserId eşleşmedi");
                return RedirectToAction("LoginRegister");
            }

            // Yeni şifre validasyonları (Register ile aynı) işlemleri uyguladık 
            if (string.IsNullOrWhiteSpace(newPassword) || newPassword.Length < 8 ||
                !newPassword.Any(char.IsUpper) ||
                !newPassword.Any(char.IsLower) ||
                !newPassword.Any(char.IsDigit) ||
                !newPassword.Any(ch => "!@#$%^&*().".Contains(ch)))
            {
                TempData["Error"] = "Şifre en az 8 karakter uzunluğunda olmalı, " +
                            "bir büyük harf, bir küçük harf, bir rakam ve " +
                            "bir özel karakter (!@#$%^&*().) içermelidir.";
                await AddSecurityLog("PasswordReset_Failed", user.Username, "Şifre validasyon hatası");
                return RedirectToAction("ResetPassword", new { token });
            }

            var newPasswordLower = newPassword.ToLower();
            if (newPasswordLower.Contains(user.Username.ToLower()) || newPasswordLower.Contains(user.Email.ToLower()))
            {
                TempData["Error"] = "Şifre kullanıcı adı veya email adresini içeremez!";
                await AddSecurityLog("PasswordReset_Failed", user.Username, "Şifre kullanıcı adı/email içeriyor");
                return RedirectToAction("ResetPassword", new { token });
            }


            //sifreyi hashle
            user.PasswordHash = BCryptNet.HashPassword(newPassword);
            _context.Users.Update(user);
            

            //tokeni kullanılmış işsaretliyoruz
            resetToken.IsUsed = true;
            _context.PasswordResetTokens.Update(resetToken);

            _context.SaveChanges();

            TempData["Message"] = "Şifreniz başarıyla sıfırlandı giriş yapabilirsiniz.";
            await AddSecurityLog("PasswordReset_Success", user.Username, "Şifre başarıyla sıfırlandı");
            return RedirectToAction("LoginRegister");
        }

        [HttpGet]
        public async Task<IActionResult> ConfirmEmail(string token)
        {
            if (string.IsNullOrEmpty(token))
            {
                TempData["Error"] = "Geçersiz token!";
                await AddSecurityLog("EmailConfirm_Failed", "Anonim", "Boş token ile deneme");
                return RedirectToAction("LoginRegister");
            }

            var user =_context.Users.FirstOrDefault(u => u.EmailConfirmationToken == token);

            if(user == null)
            {
                TempData["Error"] = "Token geçersiz!";
                await AddSecurityLog("EmailConfirm_Failed", "Anonim", "Token hiçbir kullanıcı ile eşleşmedi");
                return RedirectToAction("LoginRegister");
            }

            //Token süresi dolmuş mu
            if (!user.EmailConfirmationExpiration.HasValue || user.EmailConfirmationExpiration < DateTime.UtcNow)
            {
                //otomatik yeni token üretelim
                user.EmailConfirmationToken = GenerateSecureToken();
                user.EmailConfirmationExpiration = DateTime.UtcNow.AddHours(24);
                _context.Users.Update(user);
                _context.SaveChanges();

                var baseUrl = $"{Request.Scheme}://{Request.Host}";
                var newlink = $"{baseUrl}/Auth/ConfirmEmail?token={user.EmailConfirmationToken}";

                TempData["Error"] = "Doğrulama linkinizin süresi dolmuş. Size yeni bir link ürettik.";
                TempData["ConfirmLink"] = newlink;
                TempData["Email"] = user.Email;
                TempData["ActiveTab"] = "login";

                await AddSecurityLog("EmailConfirm_Expired", user.Username, "Token süresi dolmuş, yeni üretildi");

                return RedirectToAction("LoginRegister");

            }

            //token geçerli doğrulama başarılı
            user.EmailConfirmed = true;
            user.EmailConfirmationToken = null; //tek kullanımlık ayarlandı
            user.EmailConfirmationExpiration = null; //temizlendi
            _context.Users.Update(user);
            _context.SaveChanges();

            TempData["Message"] = "Email adresiniz başarıyla doğrulandı. Giriş yapabilirsiniz.";
            TempData["ActiveTab"] = "login";

            await AddSecurityLog("EmailConfirm_Success", user.Username, "Email doğrulandı");

            return RedirectToAction("LoginRegister");

        }

        [EnableRateLimiting("LoginPolicy")]
        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> ResendConfirmationEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
            {
                TempData["Error"] = "Geçerli bir email adresi giriniz.";
                await AddSecurityLog("ResendConfirm_Failed", "Anonim", "Boş email girildi");
                return RedirectToAction("LoginRegister");
            }

            var user = _context.Users.FirstOrDefault(u => u.Email == email);
            if(user == null)
            {
                TempData["Error"] = "Doğrulama maili gönderildi (eğer böyle bir kullanıcı varsa).";
                return RedirectToAction("LoginRegister");
            }

            if(user.EmailConfirmed)
            {
                TempData["Message"] = "Bu email adresi zaten doğrulanmış.";
                await AddSecurityLog("ResendConfirm_Skip", user.Username, "Email zaten doğrulanmıştı");
                return RedirectToAction("LoginRegister");
            }
            
            //yeni token ve süre
            user.EmailConfirmationToken = GenerateSecureToken();
            user.EmailConfirmationExpiration = DateTime.UtcNow.AddHours(24);
            _context.SaveChanges();

            var confirmLink = Url.Action("ConfirmEmail", "Auth",
                new { token = user.EmailConfirmationToken},
                protocol: HttpContext.Request.Scheme);
            
            try
            {
                await _emailService.SendLocalizedEmailAsync(
                    user,
                    "EmailConfirmSubject",
                    "EmailConfirmBody",
                    user.Username,
                    confirmLink ?? "",
                    user.EmailConfirmationExpiration?.ToLocalTime().ToString("dd.MM.yyyy HH:mm") ?? ""
            );

                TempData["Message"] = "Doğrulama maili tekrar gönderildi.";
                await AddSecurityLog("ResendConfirm_Success", user.Username, "Doğrulama maili gönderildi");
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Doğrulama maiili gönderilemedi. {Email}", user.Email);
                TempData["Error"] = "Doğrulama maili gönderilirken hata oluştu. Daha sonra tekrar deneyin.";
                await AddSecurityLog("ResendConfirm_Error", user.Username, $"Mail gönderilemedi: {ex.Message}");
            }
            
            return RedirectToAction("LoginRegister");
        }

        //test için denedim
        //[HttpGet]
        //public async Task<IActionResult> TestEmail()
        //{
        //    var subject = "MvcAuthApp - Test Email";
        //    var body = @"
        //        <h3>Merhaba Zeynep 💌</h3>
        //        <p>Bu bir test mailidir. Eğer bu maili aldıysan SMTP ayarların sorunsuz çalışıyor demektir 🎉</p>
        //        <br/>
        //       <p><i>MvcAuthApp</i></p>
        //    ";
        //    
        //   await _emailService.SendEmailAsync("zeyn3pkoc18@gmail.com", subject, body);
        //  
        //    TempData["Message"] = "Test maili gönderildi! Gmail hesabını kontrol et.";
        //   return RedirectToAction("LoginRegister");
        //}
        
        //2FA sayfası get
        [HttpGet]
        [AllowAnonymous]
        public IActionResult Verify2FA()
        {
            var uid = HttpContext.Session.GetInt32("2FA_UserId");
            if (uid == null) return RedirectToAction("LoginRegister");

            var user = _context.Users.FirstOrDefault(u => u.Id == uid.Value);
            if (user == null) return RedirectToAction("LoginRegister");

            //email maskele
            string masked = user.Email;
            int at = masked.IndexOf('@');
            if (at > 2) masked = masked.Substring(0, 2) + "****" + masked.Substring(at);

            ViewBag.MaskedEmail = masked;
            ViewBag.ExpireUnix = user.TwoFactorExpiry.HasValue
                ? new DateTimeOffset(user.TwoFactorExpiry.Value).ToUnixTimeMilliseconds()
                : 0;
            
            return View();
        }
        [HttpPost]
        [ValidateAntiForgeryToken]
        [AllowAnonymous]
        public async Task<IActionResult> Verify2FA(string code, string deviceFingerprint = "")
        {
            var uid = HttpContext.Session.GetInt32("2FA_UserId");
            if(uid == null)
            {
                TempData["Error"] = "Oturum bulunamadı. Lütfen tekrar giriş yapın.";
                await AddSecurityLog("2FA_Failed", "Anonim", "Session bulunamadı");
                return RedirectToAction("LoginRegister");    
            }

            var user = _context.Users.FirstOrDefault(u => u.Id == uid.Value);
            if (user == null)
            {
                TempData["Error"] = "Kullanıcı bulunamadı.";
                await AddSecurityLog("2FA_Failed", "Anonim", "Kullanıcı bulunamadı");
                return RedirectToAction("LoginRegister");
            }
            
            //süre kontrolü
            if (!user.TwoFactorExpiry.HasValue || user.TwoFactorExpiry < DateTime.UtcNow)
            {
                TempData["Error"] = "Doğrulama kodunun süresi dolmuş. Lütfen yeniden gönderin.";
                await AddSecurityLog("2FA_Expired", user.Username, "Kod süresi dolmuş");
                return RedirectToAction("Verify2FA");
            }

            //KOD KONTROLÜ
            if (user.TwoFactorCode != code)
            {
                TempData["Error"] = "Geçersiz doğrulama kodu!";
                await AddSecurityLog("2FA_Failed", user.Username, "Yanlış doğrulama kodu");
                return RedirectToAction("Verify2FA");
            }

            //KOD DOĞRU GİRİŞ OKE
            user.TwoFactorCode = null;
            user.TwoFactorExpiry = null;
            _context.Users.Update(user);
            _context.SaveChanges();

            await AddSecurityLog("2FA_Success", user.Username, "2FA doğrulama başarılı");
            var RememberMe = HttpContext.Session.GetString("2FA_RememberMe") =="1";

            // ✅ GEOLOCATION & DEVICE UPDATE (2FA sonrası)
            try
            {
                
                // IP tespiti — artık resolver kullanıyoruz (tanrı modu)
                var ipAddress = await _ipResolver.GetClientIpAsync(HttpContext);
                var userAgentNow = HttpContext.Request.Headers["User-Agent"].ToString();
                
                var finalFingerprint = !string.IsNullOrWhiteSpace(deviceFingerprint)
                    ? deviceFingerprint
                    : NormalizeFingerprint(userAgentNow);

                user.LastKnownDevice = finalFingerprint;

                Log.Information("🌍 [2FA GEO] Lookup başlıyor. IP={IP}", ipAddress);
                var geo = await _geo.LookupAsync(ipAddress ?? "");
                
                Log.Information("🌍 [2FA GEO] Sonuç -> {Country}, {City}, ({Lat}, {Lon})", geo.Country, geo.City, geo.Latitude, geo.Longitude);

                

                user.LastKnownIp = ipAddress ?? "unknown";
                user.LastKnownCountry = geo.Country ?? "Unknown";
                user.LastKnownLatitude = geo.Latitude;
                user.LastKnownLongitude = geo.Longitude;
                user.LastLoginAt = DateTime.UtcNow;

                _context.Attach(user);
                _context.Entry(user).State = EntityState.Modified;
                await _context.SaveChangesAsync();

                Log.Information("✅ [2FA GEO] Kullanıcı GEO bilgisi güncellendi -> {IP}, {Country}", ipAddress, geo.Country);
            }
            catch (Exception ex)
            {
                Log.Error(ex, "❌ [2FA GEO] GEO update başarısız: {Message}", ex.Message);
            }

            //yeni session üret
            var newSessionId = Guid.NewGuid().ToString();
            _context.UserSessions.Add(new UserSession
            {
                SessionId = newSessionId,
                UserId = user.Id,
                CreatedAt  =DateTime.UtcNow,
                IsActive = true
            });
            _context.SaveChanges();

            //CLAİMS
            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.Name, user.Username),
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim("SessionId", newSessionId),
                new Claim(ClaimTypes.Role, user.Role ?? "User")
            };
            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            await HttpContext.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                new ClaimsPrincipal(identity),
                new AuthenticationProperties { IsPersistent = RememberMe }
            );

            HttpContext.Session.Remove("2FA_UserId");
            HttpContext.Session.Remove("2FA_RememberMe");

            return RedirectToAction("SecretPage", "Home");
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        [AllowAnonymous]
        public async Task<IActionResult> ResendTwoFactorCode()
        {
            var uid = HttpContext.Session.GetInt32("2FA_UserId");
            if (uid == null) return RedirectToAction("LoginRegister");

            var user = _context.Users.FirstOrDefault(u => u.Id == uid.Value);
            if (user == null) return RedirectToAction("LoginRegister");

            if (!user.TwoFactorEnabled)
                return RedirectToAction("LoginRegister");
            
            string code = new Random().Next(100000, 999999).ToString();
            user.TwoFactorCode = code;
            user.TwoFactorExpiry = DateTime.UtcNow.AddMinutes(5);
            _context.Users.Update(user);
            _context.SaveChanges();

            try
            {
                await _emailService.SendLocalizedEmailAsync(
                    user,
                    "TwoFactorResendSubject",
                    "TwoFactorResendBody",
                    user.Username,
                    code
                );
            }
            catch (Exception ex)
            {
                Log.Error(ex, "❌ [2FA RESEND] SMTP timeout (VPN engeli)");
                TempData["Error"] = "Kod gönderilemedi. VPN kullanıyorsanız kapatıp tekrar deneyin.";
                return RedirectToAction("Verify2FA");
            }

            TempData["Message"] = "Yeni kod e-posta adresinize gönderildi.";
            return RedirectToAction("Verify2FA");
        }

        [HttpGet]
        [AllowAnonymous]
        public IActionResult VerifyTotp()
        {
            var uid = HttpContext.Session.GetInt32("2FA_UserId");
            if (uid == null)
            {
                Log.Debug("VerifyTotp GET - Session 2FA_UserId={Uid}", uid);
                TempData["Error"] = "Oturum bulunamadı, lütfen tekrar giriş yapın.";
                return RedirectToAction("LoginRegister");
            }

            var user = _context.Users.FirstOrDefault(u => u.Id == uid.Value);
            if (user == null)
            {
                TempData["Error"] = "Kullanıcı bulunamadı.";
                return RedirectToAction("LoginRegister");
            }
            
            // View'a kalan recovery kod sayısını geçelim adım 2 de bakarız
            ViewBag.RecoveryLeft = ParseRecoveryHashList(user.RecoveryCodesJson).Count;
            return View(); // Views/Auth/VerifyTotp.cshtml
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public async Task<IActionResult> VerifyTotp(string code, string recoveryCode, string deviceFingerprint = "")
        {
            var uid = HttpContext.Session.GetInt32("2FA_UserId");
            if (uid == null)
            {
                TempData["Error"] = "Oturumunuz bulunamadı.";
                return RedirectToAction("LoginRegister");
            }

            var user =await _context.Users.FindAsync(uid.Value);
            if (user == null)
            {
                TempData["Error"] = "Kullanıcı bulunamadı.";
                return RedirectToAction("LoginRegister");
            }

            //RECOVERY CODE KONTROLU
            if(!string.IsNullOrWhiteSpace(recoveryCode))
            {
                var ok = await TryConsumeRecoveryCode(user, recoveryCode);
                if (ok)
                {
                 return await SignInUser(user);
                }
                else
                {
                    TempData["Error"] = "Geçersiz veya kullanılmış recovery kodu.";
                    ViewBag.RecoveryLeft = ParseRecoveryHashList(user.RecoveryCodesJson).Count;
                    return View();
                }
            
            }
            //totp kontrolu
            if (!string.IsNullOrWhiteSpace(code))
            {
                try
                {
                    var totp = new Totp(Base32Encoding.ToBytes(user.TotpSecretKey));
                    bool isValid = totp.VerifyTotp(code, out _, new VerificationWindow(previous: 1, future: 1));

                    if (isValid)
                    {
                        // YENİ: FingerprintJS’ten gelen gerçek cihaz ID’sini al
                        var userAgentNow = HttpContext.Request.Headers["User-Agent"].ToString();
                        var finalFingerprint = !string.IsNullOrWhiteSpace(deviceFingerprint)
                            ? deviceFingerprint
                            : NormalizeFingerprint(userAgentNow);

                        // TOTP doğrulandıktan hemen önce gerçek cihaz ID’sini kaydet
                        user.LastKnownDevice = finalFingerprint;
                    }
                    else
                    {
                        TempData["Error"] = "Geçersiz doğrulama kodu.";
                        ViewBag.RecoveryLeft = ParseRecoveryHashList(user.RecoveryCodesJson).Count;
                        return View();
                    }
                }
                catch
                {
                    TempData["Error"] = "TOTP doğrulama sırasında hata oluştu.";
                    ViewBag.RecoveryLeft = ParseRecoveryHashList(user.RecoveryCodesJson).Count;
                    return View();
                }
            }
            TempData["Error"] = "Kod girmelisiniz.";
            ViewBag.RecoveryLeft = ParseRecoveryHashList(user.RecoveryCodesJson).Count;
            return View();
        }

        private async Task<IActionResult> SignInUser(User user)
        {
            var rememberMe = HttpContext.Session.GetString("2FA_RememberMe") == "1";
            var oldSessions = _context.UserSessions.Where(s=> s.UserId == user.Id && s.IsActive).ToList();
            foreach(var s in oldSessions) s.IsActive = false;
            _context.SaveChanges();
            
            //kod doğruysa giriş işlemini sıfırla
            var newSessionId = Guid.NewGuid().ToString();
            _context.UserSessions.Add(new UserSession
            {
                SessionId = newSessionId,
                UserId = user.Id,
                CreatedAt= DateTime.UtcNow,
                IsActive = true
            });
            _context.SaveChanges();

           
            //geolocation kayıt — resolver'dan alıyoruz
            var ip = await _ipResolver.GetClientIpAsync(HttpContext);

            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.Name, user.Username),
                new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new Claim("SessionId", newSessionId),
                new Claim(ClaimTypes.Role, user.Role ?? "User")
            };

            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            await HttpContext.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                new ClaimsPrincipal(identity),
                new AuthenticationProperties { IsPersistent = rememberMe }
            );

            //TEMİZLE
            HttpContext.Session.Remove("2FA_UserId");
            HttpContext.Session.Remove("2FA_RememberMe");
            
            return RedirectToAction("SecretPage", "Home");
        }

        [HttpGet]
        public IActionResult Enable2FA()
        {
            var userId = User.FindFirstValue(ClaimTypes.NameIdentifier);
            if (string.IsNullOrEmpty(userId))
            {
                TempData["Error"] = "Oturum bulunamadı";
                return RedirectToAction("LoginRegister");
            }

            var user = _context.Users.FirstOrDefault(u => u.Id == int.Parse(userId));
            if (user == null)
            {
                TempData["Error"] = "Kullanıcı bulunamadı.";
                return RedirectToAction("LoginRegister");
            }
            
            //yeni secret üret
            var secretBytes = KeyGeneration.GenerateRandomKey(20);
            var secretBase32 = Base32Encoding.ToString(secretBytes);

            user.TotpSecretKey = secretBase32;

            var (plainCodes, hashedCodes) = GenerateAndHashRecoveryCodes(10);
            user.RecoveryCodesJson = JsonSerializer.Serialize(hashedCodes);

            _context.Users.Update(user);
            _context.SaveChanges();

            //sessiontop koyduk verifytopa erişebilsin
            HttpContext.Session.SetInt32("2FA_UserId", user.Id);
            HttpContext.Session.SetString("2FA_RememberMe", "0");

            //outpath://link oluştur
            var issuer = "MvcAuthApp";
            var otpauthUrl = $"otpauth://totp/{issuer}:{user.Username}?secret={secretBase32}&issuer={issuer}&digits=6&algorithm=SHA1&period=30";

            //view aaktar
            ViewBag.otpauthUrl = otpauthUrl;
            ViewBag.Secret = secretBase32;
            ViewBag.RecoveryCodes = plainCodes;

            return View();
        }

        [HttpGet]
        public async Task<IActionResult> TestLocalizedEmail(string email)
        {
            if (string.IsNullOrEmpty(email))
                return Content("Email parametresi gerekli. Örnek: /Auth/TestLocalizedEmail?email=seninmail@gmail.com");
            
            var user = _context.Users.FirstOrDefault(u => u.Email == email);
            if (user == null)
                return Content("Kullanıcı bulunamadı");
            try
            {
                await _emailService.SendLocalizedEmailAsync(
                    user,
                    "EmailConfirmSubject",
                    "EmailConfirmBody",
                    user.Username,
                    "https://example.com/test-link",
                    DateTime.Now.AddHours(1).ToString("dd.MM.yyyy HH:mm")
                );
                return Content ($"Test maili {user.Locale} diliyle gönderildi ✅");
            }
            catch (Exception ex)
            {
                return Content($"❌ Hata: {ex.Message}");
            }
        }
            

        [HttpGet]
        public IActionResult AccessDenied()
        {
            return View();
        }

    }
}