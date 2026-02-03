 
using Duende.IdentityModel.Client;
using Duende.IdentityModel.OidcClient; 
using ZxAuthentication.Contract;
using ZxEnvironment;
using IBrowser = Duende.IdentityModel.OidcClient.Browser.IBrowser;

namespace ZxAuthentication.Presentation;

public enum ELoginFlow
{
    Auto,             // 自动循环: 允许穿透, 不传 identity_provider/prompt
    ExplicitProvider  // 用户点击: 不穿透, 强制 provider, 且要求重新认证
}

public interface ILoginService
{
    // 兼容旧签名: provider!=null 时按 ExplicitProvider, 否则按 Auto
    Task<bool> LoginAsync(string? provider = null, CancellationToken ct = default);

    // 新签名: 前端显式控制是否穿透
    Task<bool> LoginAsync(ELoginFlow flow, string? provider = null, CancellationToken ct = default);

    // ★ 新增: 取消未完成的登录
    Task CancelPendingAsync();

    Task LogoutAsync(CancellationToken ct = default);
    Task<string?> GetAccessTokenAsync(CancellationToken ct = default);
}
// File: ZxAuthentication.Presentation/OidcLoginService.cs

/// <summary>ILoginService -> 新 IAuthenticationService 的桥接</summary>
/// <summary>ILoginService -> 新 IAuthenticationService 的桥接</summary>
public sealed class LoginServiceShim : ILoginService
{
    private readonly IAuthenticationService _auth;
    public LoginServiceShim(IAuthenticationService auth) => _auth = auth;

    // 兼容旧签名：provider 暂时忽略（后面如果需要可在 Core 层加 ExtraParameters 支持）
    public async Task<bool> LoginAsync(string? provider = null, CancellationToken ct = default)
    {
        var r = await _auth.SignInAsync(ct);
        return r.Success && r.Value?.IsAuthenticatedEffective == true;
    }

    // 新签名：flow 目前也先忽略，统一走 Core 的 SignInAsync
    public async Task<bool> LoginAsync(ELoginFlow flow, string? provider = null, CancellationToken ct = default)
    {
        var r = await _auth.SignInAsync(ct);
        return r.Success && r.Value?.IsAuthenticatedEffective == true;
    }

    public Task CancelPendingAsync() => Task.CompletedTask;

    public async Task<string?> GetAccessTokenAsync(CancellationToken ct = default)
    {
        var r = await _auth.GetAccessTokenAsync(false, ct);
        return r.Success ? r.Value?.Value : null;
    }

    public Task LogoutAsync(CancellationToken ct = default) => _auth.SignOutAsync(ct);
}
 