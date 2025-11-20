using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.VisualBasic;
using MvcAuthApp.Data;
using MvcAuthApp.Filters;
using MvcAuthApp.Models;
using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Localization;
using MvcAuthApp.Resources;

namespace MvcAuthApp.Controllers
{
    [Authorize(Roles = "Admin")]
    [ServiceFilter(typeof(AuthSessionFilter))]
    public class AdminController : Controller
    {
        private readonly ApplicationDbContext _context;
        private readonly IStringLocalizer<SharedResource> _localizer;

        public AdminController(ApplicationDbContext context, IStringLocalizer<SharedResource> localizer)
        {
            _context = context;
             _localizer = localizer;
        }

        // Kullanıcı listesi
        [HttpGet]
        public IActionResult Users(string sortColumn = "Id", string sortOrder = "asc")
        {
            var query = _context.Users.AsQueryable();

            //sorting
            query = sortColumn switch
            {
                "Username" => (sortOrder == "asc" ? query.OrderBy(u => u.Username) : query.OrderByDescending(u => u.Username)),
                "Email" => (sortOrder == "asc" ? query.OrderBy(u => u.Email) : query.OrderByDescending(u => u.Email)),
                "Role" => (sortOrder == "asc" ? query.OrderBy(u => u.Role) : query.OrderByDescending(u => u.Role)),
                _=> (sortOrder == "asc" ? query.OrderBy(u => u.Id) : query.OrderByDescending(u => u.Id)),

            };
            
            var users = query
                .Select(u => new AdminUserListItemVM
                {
                    Id = u.Id,
                    Username = u.Username,
                    Email = u.Email,
                    Role = u.Role,
                    EmailConfirmed = u.EmailConfirmed,
                    FailedLoginAttempts = u.FailedLoginAttempts,
                    LockoutEnd = u.LockoutEnd,
                    ActiveSessions = _context.UserSessions.Count(s => s.UserId == u.Id && s.IsActive)
                })
                .ToList();

            return View(users);
        }

        // Rol güncelle
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult UpdateRole(int id, string role)
        {
            var allowed = new[] { "Admin", "User" };
            if (!allowed.Contains(role))
            {
                TempData["Error"] = _localizer["InvalidRole"];
                return RedirectToAction(nameof(Users));
            }

            var user = _context.Users.FirstOrDefault(u => u.Id == id);
            if (user == null)
            {
                TempData["Error"] = _localizer["UserNotFound"];
                return RedirectToAction(nameof(Users));
            }

            // Rol değişiyorsa güncelle
            if (user.Role != role)
            {
                var oldRole = user.Role; //eski rolü sakla
                user.Role = role;
                _context.Users.Update(user);

                // Rol değişince tüm aktif oturumlarını düşür (güvenlik)
                var sessions = _context.UserSessions.Where(s => s.UserId == user.Id && s.IsActive).ToList();
                foreach (var s in sessions) s.IsActive = false;

                _context.SaveChanges();

                //audit log kaydı
                _context.AuditLogs.Add(new AuditLog
                {
                        Action = $"Rol değiştirildi: {oldRole} → {role}",
                        PerformedBy = User.Identity?.Name ?? "Unknown",
                        TargetUserId = user.Id,
                        TargetUsername = user.Username,
                        Timestamp = DateTime.UtcNow
                });
                _context.SaveChanges();

                TempData["Message"] = $"'{user.Username}' kullanıcısının rolü '{role}' olarak güncellendi. (Aktif oturumları kapatıldı)";
            }
            else
            {
                TempData["Message"] = _localizer["RoleAlreadySelected"];
            }

            return RedirectToAction(nameof(Users));
        }

        // (Opsiyonel) Kilit aç
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Unlock(int id)
        {
            var user = _context.Users.FirstOrDefault(u => u.Id == id);
            if (user == null)
            {
                TempData["Error"] = _localizer["UserNotFound"];
                return RedirectToAction(nameof(Users));
            }

            user.LockoutEnd = null;
            user.FailedLoginAttempts = 0;
            _context.Users.Update(user);
            _context.SaveChanges();

            //audit log kaydı
            _context.AuditLogs.Add(new AuditLog
            {
                Action = "Kilit açıldı.",
                PerformedBy = User.Identity?.Name ?? "Unknown",
                TargetUsername = user.Username,
                Timestamp = DateTime.UtcNow
            });
            _context.SaveChanges();

            TempData["Message"] = string.Format(_localizer["UserUnlocked"], user.Username);
            return RedirectToAction(nameof(Users));
        }

        //ajax kilit aç
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult UnlockAjax([FromBody] DeleteRequest req)
        {
            if (req == null) 
                return Json(new { success = false, message = _localizer["InvalidRequest"] });

            var user = _context.Users.FirstOrDefault(u => u.Id == req.Id);
            if (user == null) return Json(new{ success = false, message = _localizer["UserNotFound"]});

            //zaten açık mı 
            bool wasLocked = user.LockoutEnd.HasValue && user.LockoutEnd > DateTime.UtcNow;

            user.LockoutEnd = null;
            user.FailedLoginAttempts = 0;
            _context.Users.Update(user);
            _context.SaveChanges();

            //audit log
            _context.AuditLogs.Add(new AuditLog 
            {
                Action = "Kilit açıldı.",
                PerformedBy = User.Identity?.Name ?? "Unknown",
                TargetUserId = user.Id,
                TargetUsername = user.Username,
                Timestamp = DateTime.UtcNow
            });
            _context.SaveChanges();

            return Json(new
            {
                success = true,
                message = wasLocked 
                    ? string.Format(_localizer["UserUnlocked"], user.Username)
                    : string.Format(_localizer["UserAlreadyUnlocked"], user.Username),
                id = user.Id,
                failed = user.FailedLoginAttempts,
                isLocked = false
            });
        }

        // Kullanıcı sil
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Delete(int id)
        {
            var user = _context.Users.FirstOrDefault(u => u.Id == id);
            if (user == null)
            {
                TempData["Error"] = _localizer["UserNotFound"];
                return RedirectToAction(nameof(Users));
            }

            _context.Users.Remove(user);

            // O kullanıcıya ait aktif sessionları da silelim (güvenlik için)
            var sessions = _context.UserSessions.Where(s => s.UserId == id).ToList();
            _context.UserSessions.RemoveRange(sessions);

            _context.SaveChanges();

            //auditlog kayıt
            _context.AuditLogs.Add(new AuditLog
            {
                Action = "Kullanıcı silindi.",
                PerformedBy = User.Identity?.Name ?? "Unknown",
                TargetUsername = user.Username,
                Timestamp = DateTime.UtcNow
            });
            _context.SaveChanges();

           TempData["Message"] = string.Format(_localizer["UserDeleted"], user.Username);
           return RedirectToAction(nameof(Users));
        }
        //AJAX kullanıcı sil 
        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult DeleteAjax([FromBody] DeleteRequest req)
        {
            if (req == null)
                return Json(new { success = false, message = _localizer["InvalidRequest"] });
            
            var user = _context.Users.FirstOrDefault(u => u.Id == req.Id);
            if (user == null)
                return Json(new { success = false, message = _localizer["UserNotFound"] });

            _context.Users.Remove(user);
            var sessions =  _context.UserSessions.Where(s => s.UserId == req.Id).ToList();
            _context.UserSessions.RemoveRange(sessions);
            _context.SaveChanges();
            

            //auditlog 
            _context.AuditLogs.Add(new AuditLog
            {
                Action = "Kullanıcı silindi",
                PerformedBy = User.Identity?.Name ?? "Unknown",
                TargetUsername = user.Username,
                Timestamp = DateTime.UtcNow
            });
            _context.SaveChanges();

            return Json(new { success = true, message = string.Format(_localizer["UserDeleted"], user.Username), id = req.Id });
        }

        //json dto
        public class DeleteRequest
        {
            public int Id { get; set;}
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult ConfirmEmail(int id)
        {
            var user = _context.Users.FirstOrDefault(u => u.Id == id);
            if (user == null)
            {
                TempData["Error"] = _localizer["UserNotFound"];
                return RedirectToAction(nameof(Users));
            }
            
            if (user.EmailConfirmed)
            {
                TempData["Message"] = string.Format(_localizer["UserAlreadyVerified"], user.Username);
                return RedirectToAction(nameof(Users));
            }

            user.EmailConfirmed = true;
            user.EmailConfirmationToken = null;
            user.EmailConfirmationExpiration =null;

            _context.Users.Update(user);
            _context.SaveChanges();

            //audit log kaydı
            _context.AuditLogs.Add(new AuditLog
            {
                Action = "Email doğrulandı.",
                PerformedBy = User.Identity?.Name ?? "Unknown",
                TargetUserId = user.Id,
                TargetUsername = user.Username,
                Timestamp = DateTime.UtcNow
            });
            _context.SaveChanges();

            TempData["Message"] = string.Format(_localizer["EmailConfirmed"], user.Username);
            return RedirectToAction(nameof(Users));
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult ConfirmEmailAjax([FromBody] DeleteRequest req)
        {
            if (req == null) return Json(new { success = false, message = _localizer["InvalidRequest"] });

            var user = _context.Users.FirstOrDefault(u => u.Id == req.Id);
            if (user == null) return Json(new { success = false, message = _localizer["UserNotFound"] });
            
            if(!user.EmailConfirmed)
            {
                user.EmailConfirmed = true;
                user.EmailConfirmationToken = null;
                user.EmailConfirmationExpiration = null;
                _context.Users.Update(user);
                _context.SaveChanges();

                _context.AuditLogs.Add(new AuditLog
                {
                    Action = "Email doğrulandı.",
                    PerformedBy = User.Identity?.Name ?? "Unknown",
                    TargetUserId = user.Id,
                    TargetUsername = user.Username,
                    Timestamp = DateTime.UtcNow

                });
                _context.SaveChanges();
            }
            return Json(new
            {
                success = true,
                message = user.EmailConfirmed
                    ? string.Format(_localizer["EmailConfirmed"], user.Username)
                    : string.Format(_localizer["EmailConfirmationFailed"], user.Username),
                id = user.Id,
                emailConfirmed = user.EmailConfirmed
            });
        }

        [HttpGet]
        public IActionResult Logs(string? search, int? targetUserId, DateTime? startDate, DateTime? endDate, int pageNumber =1, int pageSize = 20)
        {
            var query = _context.AuditLogs.AsQueryable();

            //arama
            if (!string.IsNullOrWhiteSpace(search))
            {
                query = query.Where(l =>
                     (l.Action ?? "").Contains(search) ||
                     (l.PerformedBy ?? "").Contains(search) ||
                     (l.TargetUsername ?? "").Contains(search));
            }
            
            //kullanıcıya göre filtre
            if (targetUserId.HasValue)
            {
                query = query.Where(l => l.TargetUserId == targetUserId.Value);
            }

            //tarih aralığında filtre

            if (startDate.HasValue)
            {
                var sUtc = DateTime.SpecifyKind(startDate.Value.Date, DateTimeKind.Utc);
                query = query.Where(l => l.Timestamp >= sUtc);
            }
            if (endDate.HasValue)
            {
                var eUtc = DateTime.SpecifyKind(endDate.Value.Date.AddDays(1), DateTimeKind.Utc);
                query = query.Where(l => l.Timestamp < eUtc);
            }

            //toplam kayıt sayısı
            var totalLogs = query.Count();

            var logs = query
                .OrderByDescending(l => l.Timestamp)
                .Skip((pageNumber - 1) * pageSize)
                .Take(pageSize) // son 100 kayıttan değiştirdik sayfa ekledim
                .ToList();
            
            //viewbag ile sayfalama bilgilerini gönder
            ViewBag.pageNumber  = pageNumber;
            ViewBag.pageSize = pageSize;
            ViewBag.totalLogs = totalLogs;

            return View(logs);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult GetUsersData()
        {
            var draw = Request.Form["draw"].FirstOrDefault();
            var start = Convert.ToInt32(Request.Form["start"].FirstOrDefault() ?? "0");
            var length = Convert.ToInt32(Request.Form["length"].FirstOrDefault() ?? "10");
            var sortColumnIndex = Request.Form["order[0][column]"].FirstOrDefault();
            var sortDirection = Request.Form["order[0][dir]"].FirstOrDefault();
            var searchValue = Request.Form["search[value]"].FirstOrDefault();

            var totalRecords = _context.Users.Count();

            var query = _context.Users.AsQueryable();

            //arama
            if (!string.IsNullOrEmpty(searchValue))
            {
                query = query.Where(u =>
                u.Username.Contains(searchValue) ||
                u.Email.Contains(searchValue) ||
                u.Role.Contains(searchValue));
            }

            //filtrelenmiş kayıt sayısı
            var recordsFiltered = query.Count();

            //sıralama
            switch (sortColumnIndex)
            {
                case "1": query = (sortDirection == "asc") ? query.OrderBy(u => u.Username) : query.OrderByDescending(u => u.Username); break;
                case "2": query = (sortDirection == "asc") ? query.OrderBy(u => u.Email) : query.OrderByDescending(u => u.Email); break;
                case "3": query = (sortDirection == "asc") ? query.OrderBy(u => u.Role) : query.OrderByDescending(u => u.Role); break;
                default: query = (sortDirection == "asc") ? query.OrderBy(u => u.Id) : query.OrderByDescending(u => u.Id); break;
            }
            
            //paging
            var data = query
                .Skip(start)
                .Take(length)
                .Select(u => new {
                    id = u.Id,
                    username = u.Username,
                    email = u.Email,
                    role = u.Role,
                    emailConfirmed = u.EmailConfirmed,
                    failedLoginAttempts = u.FailedLoginAttempts,
                    lockoutEnd= u.LockoutEnd,
                    activeSessions = _context.UserSessions.Count(s => s.UserId == u.Id && s.IsActive)
                })
                .ToList();
            return Json(new {
                draw = draw,
                recordsTotal = totalRecords,
                recordsFiltered = recordsFiltered,
                data = data
            });
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult UpdateRoleAjax([FromBody] RoleUpdateRequest req)
        {
            if (req == null) return Json(new { success = false, message = _localizer["InvalidRequest"] });

            var allowed = new[] { "Admin", "User" };
            if (!allowed.Contains(req.Role))
                return Json(new { success = false, message = _localizer["InvalidRole"] });
            
            var user = _context.Users.FirstOrDefault (u => u.Id == req.Id);
            if (user == null) return Json(new { success = false, message = _localizer["UserNotFound"] });

            var oldRole = user.Role;
            if (user.Role != req.Role)
            {
                user.Role = req.Role;
                _context.Users.Update(user);

                //rol değişince aktif oturumları sonlandır
                var sessions = _context.UserSessions.Where(s => s.UserId == user.Id && s.IsActive).ToList();
                foreach (var s in sessions) s.IsActive = false;

                _context.SaveChanges();

                //auditlog
                _context.AuditLogs.Add(new AuditLog
                {
                    Action = $"Rol değiştirildi: {oldRole} → {req.Role} ",
                    PerformedBy = User.Identity?.Name ?? "Unknown",
                    TargetUserId = user.Id,
                    TargetUsername = user.Username,
                    Timestamp = DateTime.UtcNow
                });
                _context.SaveChanges();

                return Json(new { success = true, message = $"'{user.Username}' rolü '{req.Role}' olarak güncellendi. (Oturumlar kapatıldı.)" });
            }

            return Json(new { success = true, message = _localizer["RoleAlreadySelected"] });
        }
        public class RoleUpdateRequest
        {
            public int Id { get; set; }
            public string Role { get; set; } = "";
        }
    } 
    

    // Basit ViewModel (aynı dosyada durabilir)
    public class AdminUserListItemVM
    {
        public int Id { get; set; }
        public string Username { get; set; } = "";
        public string Email { get; set; } = "";
        public string Role { get; set; } = "User";
        public bool EmailConfirmed { get; set; }
        public int FailedLoginAttempts { get; set; }
        public DateTime? LockoutEnd { get; set; }
        public int ActiveSessions { get; set; }
    }
}