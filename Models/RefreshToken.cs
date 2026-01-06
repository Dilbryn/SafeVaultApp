namespace SafeVaultApp.Models;

public class RefreshToken
{
    public int Id { get; set; }
    public string Token { get; set; } = default!;
    public DateTime Expires { get; set; }
    public bool Revoked { get; set; }
    public DateTime Created { get; set; }
    public string CreatedByIp { get; set; } = default!;

    public int UserId { get; set; }
    public User User { get; set; } = default!;

    public bool IsActive => !Revoked && DateTime.UtcNow <= Expires;
}

