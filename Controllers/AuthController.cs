using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using BCrypt.Net;
using Ganss.Xss;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using SafeVaultApp.Data;
using SafeVaultApp.DTOs;
using SafeVaultApp.Models;
using Microsoft.AspNetCore.RateLimiting;

namespace SafeVaultApp.Controllers;

[ApiController]
[Route("auth")]
public class AuthController : ControllerBase
{
    private readonly AppDbContext _db;
    private readonly IConfiguration _config;

    public AuthController(AppDbContext db, IConfiguration config)
    {
        _db = db;
        _config = config;
    }

    // ---------------------------
    // Register
    // ---------------------------
    [HttpPost("register")]
    public async Task<IActionResult> Register(LoginRequest request)
    {
        var sanitizer = new HtmlSanitizer();

        var cleanUserName = sanitizer.Sanitize(request.UserName);
        var cleanEmail = sanitizer.Sanitize($"{request.UserName}@example.com");

        if (string.IsNullOrWhiteSpace(cleanUserName) || string.IsNullOrWhiteSpace(request.Password))
            return BadRequest("Username and password required");

        var exists = await _db.Users.AnyAsync(u => u.UserName == cleanUserName);
        if (exists) return BadRequest("Username already taken");

        var hash = BCrypt.Net.BCrypt.HashPassword(request.Password);

        var user = new User
        {
            UserName = cleanUserName,
            Email = cleanEmail,
            PasswordHash = hash,
            Role = "User"
        };

        _db.Users.Add(user);
        await _db.SaveChangesAsync();

        return Ok();
    }

    // ---------------------------
    // Login (Rate Limited)
    // ---------------------------
    [EnableRateLimiting("loginLimiter")]
    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginRequest request)
    {
        var user = await _db.Users
            .Include(u => u.RefreshTokens)
            .FirstOrDefaultAsync(u => u.UserName == request.UserName);

        if (user == null || !BCrypt.Net.BCrypt.Verify(request.Password, user.PasswordHash))
            return Unauthorized("Invalid credentials");

        var accessToken = GenerateJwtToken(user);
        var refreshToken = GenerateRefreshToken(HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown");

        user.RefreshTokens.Add(refreshToken);
        await _db.SaveChangesAsync();

        return Ok(new
        {
            accessToken,
            refreshToken = refreshToken.Token
        });
    }

    // ---------------------------
    // Refresh Token
    // ---------------------------
    [HttpPost("refresh")]
    public async Task<IActionResult> Refresh(RefreshRequest request)
    {
        var refreshToken = await _db.RefreshTokens
            .Include(r => r.User)
            .FirstOrDefaultAsync(r => r.Token == request.RefreshToken);

        if (refreshToken == null || !refreshToken.IsActive)
            return Unauthorized("Invalid refresh token");

        var user = refreshToken.User;

        var newAccessToken = GenerateJwtToken(user);
        var newRefreshToken = GenerateRefreshToken(HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown");

        refreshToken.Revoked = true;
        user.RefreshTokens.Add(newRefreshToken);

        await _db.SaveChangesAsync();

        return Ok(new
        {
            accessToken = newAccessToken,
            refreshToken = newRefreshToken.Token
        });
    }

    // ---------------------------
    // Revoke Refresh Token
    // ---------------------------
    [Authorize]
    [HttpPost("revoke")]
    public async Task<IActionResult> Revoke(RefreshRequest request)
    {
        var refreshToken = await _db.RefreshTokens
            .Include(r => r.User)
            .FirstOrDefaultAsync(r => r.Token == request.RefreshToken);

        if (refreshToken == null || !refreshToken.IsActive)
            return NotFound("Token not found or already revoked");

        var userId = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier)!);
        if (refreshToken.UserId != userId)
            return Forbid();

        refreshToken.Revoked = true;
        await _db.SaveChangesAsync();

        return Ok();
    }

    // ---------------------------
    // Helpers
    // ---------------------------
    private string GenerateJwtToken(User user)
    {
        var jwt = _config.GetSection("Jwt");
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwt["Key"]!));
        var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var claims = new[]
        {
            new Claim(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new Claim(ClaimTypes.Name, user.UserName),
            new Claim(ClaimTypes.Role, user.Role)
        };

        var token = new JwtSecurityToken(
            issuer: jwt["Issuer"],
            audience: jwt["Audience"],
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(int.Parse(jwt["AccessTokenMinutes"]!)),
            signingCredentials: creds
        );

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    private RefreshToken GenerateRefreshToken(string ipAddress)
    {
        var jwt = _config.GetSection("Jwt");
        var days = int.Parse(jwt["RefreshTokenDays"]!);

        return new RefreshToken
        {
            Token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(64)),
            Expires = DateTime.UtcNow.AddDays(days),
            Created = DateTime.UtcNow,
            CreatedByIp = ipAddress
        };
    }
}
