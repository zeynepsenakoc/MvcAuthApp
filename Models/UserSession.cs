using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace MvcAuthApp.Models
{
    public class UserSession
    {
        [Key]
        public int Id { get; set; }

        [Required]
        public string SessionId { get; set; } = null!; // oturuma özel id

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;

        public bool IsActive { get; set; } = true; // oturum açık mı?

        [ForeignKey(nameof(User))]
        public int UserId { get; set; } // hangi kullanıcıya bağlı

        public User User { get; set; } = null!;
    }
}