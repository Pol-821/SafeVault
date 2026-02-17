using Microsoft.EntityFrameworkCore;

namespace SafeVaultApi.Data
{
    public class SafeVaultDbContext : DbContext
    {
        public SafeVaultDbContext(DbContextOptions<SafeVaultDbContext> options) : base(options)
        {
        }

        public DbSet<User> Users { get; set; }

        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            // Configure User entity
            modelBuilder.Entity<User>(entity =>
            {
                entity.HasKey(e => e.Id);
                entity.Property(e => e.Username)
                    .IsRequired()
                    .HasMaxLength(256);
                entity.Property(e => e.Password)
                    .IsRequired()
                    .HasMaxLength(1024);
                entity.Property(e => e.Role)
                    .HasMaxLength(128)
                    .HasDefaultValue("User");
                entity.Property(e => e.CreatedAt)
                    .HasDefaultValueSql("GETUTCDATE()");

                // Unique constraint on Username
                entity.HasIndex(e => e.Username).IsUnique();
            });
        }
    }
}
