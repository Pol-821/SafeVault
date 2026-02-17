using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace SafeVaultApi.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class DataController : ControllerBase
    {
        // Public endpoint accessible to everyone
        [HttpGet("public")]
        [AllowAnonymous]
        public IActionResult Public()
        {
            return Ok(new { message = "This is public data." });
        }

        // Secure endpoint accessible only to users with the 'Admin' role
        [HttpGet("secure-data")]
        [Authorize(Roles = "Admin")]
        public IActionResult SecureData()
        {
            return Ok(new { message = "This is secure data for Admins only." });
        }
    }
}
