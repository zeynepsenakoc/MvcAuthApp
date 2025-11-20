using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using MvcAuthApp.Data;
using System.Linq;
using System.Security.Claims;

namespace MvcAuthApp.Controllers.Api
{
    [Authorize]
    [Route("api/[controller]")]
    [ApiController]
    public class ThemeController : ControllerBase
    {
        private readonly ApplicationDbContext _context;

        public ThemeController(ApplicationDbContext context)
        {
            _context = context;
        }

        [HttpPost("SetTheme")]
        public IActionResult SetTheme([FromBody] string theme)
        {
            var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
            if (userIdClaim == null) return Unauthorized();

            if (string.IsNullOrWhiteSpace(theme)) 
                return BadRequest(new { success = false, message = "Geçersiz tema seçildi." });

            int userId = int.Parse(userIdClaim.Value);
            var user = _context.Users.FirstOrDefault(u => u.Id == userId);
            if (user == null) return NotFound();

            user.Theme = theme;
            _context.Users.Update(user);
            _context.SaveChanges();

            return Ok(new { success = true, theme });
        }

        [HttpGet("GetTheme")]
        public IActionResult GetTheme()
        {
            var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier);
            if (userIdClaim == null) return Unauthorized();

            int userId = int.Parse(userIdClaim.Value);
            var user = _context.Users.FirstOrDefault(u => u.Id == userId);
            if (user == null) return NotFound();

            return Ok(new { theme = user.Theme ?? "light" });
        }
    }
}