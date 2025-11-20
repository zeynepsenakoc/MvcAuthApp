using Microsoft.EntityFrameworkCore;
using MvcAuthApp.Models; 

namespace MvcAuthApp.Data
{
    public class ApplicationDbContext : DbContext
    {
        public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : base(options)
        {
        }

        public DbSet<User> Users { get; set; } = null!; // USER TABLOSU
        public DbSet<UserSession> UserSessions { get; set; } = null!; // USERSESSION TABLOSU
        public DbSet<PasswordResetToken> PasswordResetTokens { get; set; } = null!; // ŞİFRE SIFIRLAMA TOKEN TABLOSU
        public DbSet<AuditLog> AuditLogs { get; set; }
        public DbSet<SecurityLog> SecurityLogs { get; set; }

        public DbSet<PasswordHistory> PasswordHistories { get; set; } = null!;

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);
            
            modelBuilder.Entity<SecurityLog>()
                .HasIndex(l => l.Username);
            modelBuilder.Entity<SecurityLog>()
                .HasIndex(l => l.IpAddress);
            modelBuilder.Entity<SecurityLog>()
                .HasIndex(l => l.EventType);
            modelBuilder.Entity<SecurityLog>()
                .HasIndex(l => l.CreatedAt);

        }
    }
}