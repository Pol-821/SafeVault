using System.ComponentModel.DataAnnotations;

namespace SafeVaultApi.Data
{
    public class User
    {
        [Key]
        public int Id { get; set; }

        [Required]
        [MaxLength(256)]
        public string Username { get; set; } = string.Empty;

        [Required]
        [MaxLength(1024)]
        public string Password { get; set; } = string.Empty;

        [MaxLength(128)]
        public string Role { get; set; } = "User";

        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    }
}
