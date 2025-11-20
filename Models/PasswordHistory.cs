using System;
using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace MvcAuthApp.Models
{
    public class PasswordHistory
    {
        [Key]
        public int Id { get; set; }

        [Required]
        [ForeignKey("User")]
        public int UserId { get; set; }

        [Required]
        [MaxLength(255)]
        public string PasswordHash { get; set; } = null!;

        public DateTime ChangedAt { get; set; } = DateTime.UtcNow;

        // Navigation property (isteğe bağlı ama güzel olur)
        public User? User { get; set; }
    }
}