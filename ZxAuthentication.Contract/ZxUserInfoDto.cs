 
using ZxEnvironment;

namespace ZxAuthentication.Contract;



public sealed class ZxUserInfoDto
{
    public string? sub { get; set; }
    public string? name { get; set; }
    public string? email { get; set; }
    public string? provider { get; set; }
    public string? picture { get; set; }
    public bool isAuthenticated { get; set; }
}
public interface IZxUserInfoClient
{
    Task<ZxUserInfoDto?> GetAsync(EnvParam env, string accessToken, CancellationToken ct = default);
    Task<ZxUserInfoDto?> GetByCookieAsync(EnvParam env, CancellationToken ct = default);
    Task<bool> LogoutByCookieAsync(EnvParam env, CancellationToken ct = default);
}


/// <summary>
/// 面向调用方的轻量投影; 字段名与前端使用保持一致, 便于直接映射.
/// 注意: 这是传输投影, 不是领域模型.
/// </summary>
public sealed class ZxUserInfoCookieProjection
{
    public bool isAuthenticated { get; set; }
    public string? sub { get; set; }
    public string? name { get; set; }
    public string? email { get; set; }
    public string? provider { get; set; }
    public string? picture { get; set; }
}