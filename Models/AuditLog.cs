using System.ComponentModel.DataAnnotations;

namespace MvcAuthApp.Models
{
    public class AuditLog
    {
        [Key]
        public int Id { get; set; }

        [Required]
        public string Action { get; set; } = "";  // Yapılan işlem (örn: "Rol Güncelleme", "Kullanıcı Silme")

        [Required]
        public string PerformedBy { get; set; } = "";  // İşlemi yapan admin (örn: "ZeynepSena")

        public int? TargetUserId { get; set; }  // Hangi kullanıcı üzerinde işlem yapıldı

        public string? TargetUsername { get; set; }

        public DateTime Timestamp { get; set; } = DateTime.UtcNow; // Zaman
    }
}