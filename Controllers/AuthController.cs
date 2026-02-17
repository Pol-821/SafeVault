using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using System.ComponentModel.DataAnnotations;
using System.Threading.Tasks;
using SafeVaultApi.Helpers;
using SafeVaultApi.Data;
using System.Security.Claims;
using System.IdentityModel.Tokens.Jwt;
using Microsoft.IdentityModel.Tokens;
using System.Text;
using BCrypt.Net;
using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore;

namespace SafeVaultApi.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class AuthController : ControllerBase
    {
        private readonly SafeVaultDbContext _dbContext;
        private readonly ILogger<AuthController> _logger;
        private readonly Microsoft.Extensions.Configuration.IConfiguration _configuration;

        public AuthController(SafeVaultDbContext dbContext, IConfiguration configuration, ILogger<AuthController> logger)
        {
            _dbContext = dbContext;
            _logger = logger;
            _configuration = configuration;
        }

        private string GenerateJwtToken(AppUser user)
        {
            var jwtKey = _configuration["JwtKey"] ?? "ThisIsASecretKeyForSafeVaultApplication123!";
            var key = new SymmetricSecurityKey(Encoding.ASCII.GetBytes(jwtKey));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.Name, user?.Username ?? string.Empty),
                new Claim(ClaimTypes.Role, user?.Role ?? string.Empty)
            };

            var token = new JwtSecurityToken(
                claims: claims,
                expires: DateTime.UtcNow.AddHours(1),
                signingCredentials: creds
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        [HttpPost("register")]
        public async Task<IActionResult> Register([FromBody] RegisterRequest request)
        {
            if (request == null)
                return BadRequest("Invalid request payload.");

            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            if (!ValidationHelpers.IsValidInput(request.Username) || !ValidationHelpers.IsValidInput(request.Password, "!@#$%^&*?"))
            {
                return BadRequest("Invalid input format.");
            }

            try
            {
                // Check if user already exists
                var userExists = await _dbContext.Users.AnyAsync(u => u.Username == request.Username);
                if (userExists)
                {
                    return Conflict(new { message = "Username already exists" });
                }

                // Hash the password
                var hashed = BCrypt.Net.BCrypt.HashPassword(request.Password);

                // Create new user
                var newUser = new User
                {
                    Username = request.Username,
                    Password = hashed,
                    Role = request.Role ?? "User",
                    CreatedAt = DateTime.UtcNow
                };

                // Add to database
                _dbContext.Users.Add(newUser);
                await _dbContext.SaveChangesAsync();

                return Ok(new { message = "User registered" });
            }
            catch (DbUpdateException ex)
            {
                var errorId = Guid.NewGuid().ToString();
                var userMasked = request?.Username is null ? "***" : (request.Username.Length > 0 ? request.Username.Substring(0, 1) + "***" : "***");
                var ip = HttpContext?.Connection?.RemoteIpAddress?.ToString() ?? "unknown";
                _logger.LogError(ex, "Database error ({ErrorId}) during register. User: {UserMasked}, IP: {IP}", errorId, userMasked, ip);
                return StatusCode(500, new { message = "Internal server error.", errorId });
            }
            catch (Exception ex)
            {
                var errorId = Guid.NewGuid().ToString();
                var userMasked = request?.Username is null ? "***" : (request.Username.Length > 0 ? request.Username.Substring(0, 1) + "***" : "***");
                var ip = HttpContext?.Connection?.RemoteIpAddress?.ToString() ?? "unknown";
                _logger.LogError(ex, "Unexpected error ({ErrorId}) during register. User: {UserMasked}, IP: {IP}", errorId, userMasked, ip);
                return StatusCode(500, new { message = "Internal server error.", errorId });
            }
        }

        public class LoginRequest
        {
            [Required]
            [StringLength(256, MinimumLength = 1)]
            public required string Username { get; set; }

            [Required]
            [StringLength(1024, MinimumLength = 1)]
            public required string Password { get; set; }
        }

        public class RegisterRequest
        {
            [Required]
            [StringLength(256, MinimumLength = 1)]
            public required string Username { get; set; }

            [Required]
            [StringLength(1024, MinimumLength = 6)]
            public required string Password { get; set; }

            [StringLength(128)]
            public string Role { get; set; } = "User";
        }

        public class AppUser
        {
            public required string Username { get; set; }
            public required string Role { get; set; }
        }

        [HttpPost("login")]
        public async Task<IActionResult> Login([FromBody] LoginRequest request)
        {
            if (request == null)
                return BadRequest("Invalid request payload.");

            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            // Basic input allow-list validation
            if (!ValidationHelpers.IsValidInput(request.Username) || !ValidationHelpers.IsValidInput(request.Password, "!@#$%^&*?"))
            {
                return BadRequest("Invalid input format.");
            }

            // Local helper to mask usernames in logs to reduce PII exposure
            static string MaskUsername(string s)
            {
                if (string.IsNullOrEmpty(s)) return "***";
                if (s.Length == 1) return s + "***";
                if (s.Length == 2) return s.Substring(0, 1) + "***";
                return s.Substring(0, 1) + new string('*', Math.Min(3, s.Length - 2)) + s.Substring(s.Length - 1);
            }

            try
            {
                // Find user by username
                var user = await _dbContext.Users.FirstOrDefaultAsync(u => u.Username == request.Username);

                var userMasked = MaskUsername(request.Username);
                var ip = HttpContext?.Connection?.RemoteIpAddress?.ToString() ?? "unknown";

                if (user != null && BCrypt.Net.BCrypt.Verify(request.Password, user.Password))
                {
                    var appUser = new AppUser { Username = user.Username, Role = user.Role };
                    var token = GenerateJwtToken(appUser);
                    _logger.LogInformation("Login successful for user {UserMasked} from {IP}", userMasked, ip);
                    return Ok(new { token });
                }

                _logger.LogWarning("Failed login attempt for user {UserMasked} from {IP}", userMasked, ip);
                return Unauthorized(new { message = "Invalid credentials" });
            }
            catch (DbUpdateException ex)
            {
                var errorId = System.Guid.NewGuid().ToString();
                var userMasked = MaskUsername(request?.Username ?? "");
                var ip = HttpContext?.Connection?.RemoteIpAddress?.ToString() ?? "unknown";
                _logger.LogError(ex, "Database error ({ErrorId}) during login. User: {UserMasked}, IP: {IP}", errorId, userMasked, ip);
                return StatusCode(500, new { message = "Internal server error.", errorId });
            }
            catch (System.Exception ex)
            {
                var errorId = System.Guid.NewGuid().ToString();
                var userMasked = MaskUsername(request?.Username ?? "");
                var ip = HttpContext?.Connection?.RemoteIpAddress?.ToString() ?? "unknown";
                _logger.LogError(ex, "Unexpected error ({ErrorId}) during login. User: {UserMasked}, IP: {IP}", errorId, userMasked, ip);
                return StatusCode(500, new { message = "Internal server error.", errorId });
            }
        }

        // Step 4: Internal Test Endpoint
        // Call this via GET /api/auth/test-security
        [HttpGet("test-security")]
        public IActionResult RunSecurityTests()
        {
            // Simulate the attack described in the guide
            string maliciousInput = "<script>alert('XSS');</script>";
            
            bool isSafe = ValidationHelpers.IsValidXSSInput(maliciousInput);

            if (!isSafe)
            {
                return Ok("✅ XSS Test Passed: The system correctly identified and rejected the malicious input.");
            }
            else
            {
                return BadRequest("❌ XSS Test Failed: The system allowed the malicious input.");
            }
        }
    }
}