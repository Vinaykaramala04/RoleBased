using JwtAuthSimple.Data;               // for AppDbContext
using JwtAuthSimple.Models;            // for User model
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace JwtAuthSimple.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class TokenController : ControllerBase
    {
        private readonly AppDbContext _con;
        private readonly IConfiguration _config;

        public TokenController(AppDbContext con, IConfiguration config)
        {
            _con = con;
            _config = config;
        }

        // POST: api/token
        [HttpPost]
        public async Task<IActionResult> Post([FromBody] User userData)
        {
            if (userData == null || string.IsNullOrEmpty(userData.Username) || string.IsNullOrEmpty(userData.Password))
            {
                return BadRequest("Invalid request data");
            }

            var user = await GetUser(userData.Username, userData.Password);

            if (user == null)
            {
                return Unauthorized("Invalid credentials");
            }

            var token = GenerateToken(user);

            return Ok(new { token });
        }

        // Helper method to fetch user from DB
        private async Task<User?> GetUser(string username, string password)
        {
            return await _con.Users
                .FirstOrDefaultAsync(u => u.Username == username && u.Password == password);
        }

        // Generate JWT token
        private string GenerateToken(User user)
        {
            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.Name, user.Username ?? string.Empty),
                new Claim(ClaimTypes.Role, user.Role ?? "User")  // ✅ Add role claim
            };

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:Key"]!));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var token = new JwtSecurityToken(
                issuer: _config["Jwt:Issuer"],              // ✅ Match Program.cs validation
                audience: _config["Jwt:Audience"],          // ✅ Match Program.cs validation
                claims: claims,
                expires: DateTime.Now.AddHours(2),
                signingCredentials: creds
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }
    }
}
