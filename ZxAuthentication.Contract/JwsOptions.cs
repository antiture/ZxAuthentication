using Microsoft.IdentityModel.Tokens; 
using System.IdentityModel.Tokens.Jwt; 
using System.Security.Claims;
using System.Text; 

namespace ZxAuthentication.Contract;

public sealed class JwsOptions
{
    // 生产建议用 RSA/EC，这里演示 HS256
    public string HmacSecret { get; set; } = default!; // 长度≥32字节
    public string ExpectedIssuer { get; set; } = "zx-adapter";
    public string ExpectedAudience { get; set; } = "zx-gateway";
}
public sealed class JwsService
{
    private readonly JwsOptions _opt;
    private readonly SigningCredentials _signing;
    private readonly TokenValidationParameters _validation;

    public JwsService(JwsOptions opt)
    {
        _opt = opt;
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(opt.HmacSecret));
        _signing = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        _validation = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = opt.ExpectedIssuer,
            ValidateAudience = true,
            ValidAudience = opt.ExpectedAudience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = key,
            RequireExpirationTime = true,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30)
        };
    }

    public string Sign(ExternalAssertion a)
    {
        var claims = new List<Claim>
        {
            new("provider", a.Provider),
            new("provider_sub", a.ProviderSubject)
        };
        if (!string.IsNullOrWhiteSpace(a.Name)) claims.Add(new Claim(ClaimTypes.Name, a.Name));
        if (!string.IsNullOrWhiteSpace(a.Email)) claims.Add(new Claim(ClaimTypes.Email, a.Email));
        if (!string.IsNullOrWhiteSpace(a.Picture)) claims.Add(new Claim("picture", a.Picture));

        var jwt = new JwtSecurityToken(
            issuer: a.Issuer,
            audience: a.Audience,
            claims: claims,
            notBefore: DateTimeOffset.FromUnixTimeSeconds(a.NotBefore).UtcDateTime,
            expires: DateTimeOffset.FromUnixTimeSeconds(a.Expiration).UtcDateTime,
            signingCredentials: _signing
        );
        return new JwtSecurityTokenHandler().WriteToken(jwt);
    }

    public ExternalAssertion ValidateAndRead(string jws)
    {
        var handler = new JwtSecurityTokenHandler();
        var principal = handler.ValidateToken(jws, _validation, out var token);

        var p = principal;
        return new ExternalAssertion
        {
            Issuer = _opt.ExpectedIssuer,
            Audience = _opt.ExpectedAudience,
            Expiration = ((JwtSecurityToken)token).ValidTo.ToUniversalTime().Subtract(
                         DateTime.UnixEpoch).Ticks / TimeSpan.TicksPerSecond,
            NotBefore = ((JwtSecurityToken)token).ValidFrom.ToUniversalTime().Subtract(
                         DateTime.UnixEpoch).Ticks / TimeSpan.TicksPerSecond,
            Provider = p.FindFirst("provider")?.Value ?? "",
            ProviderSubject = p.FindFirst("provider_sub")?.Value ?? "",
            Name = p.FindFirst(ClaimTypes.Name)?.Value,
            Email = p.FindFirst(ClaimTypes.Email)?.Value,
            Picture = p.FindFirst("picture")?.Value
        };
    }
}