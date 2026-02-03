// File: ZxAuthentication.Adapter.Maui/ZxUserInfoClientMaui.cs
using System.Net.Http.Headers;
using System.Text.Json;
using ZxAuthentication.Contract;
using ZxEnvironment;

namespace ZxAuthentication.Adapter.Maui;

/// <summary>
/// MAUI 端 UserInfo 客户端; 不依赖浏览器 Cookie;
/// 本次修改要点:
/// 1) 统一使用 ZxConstant 与 ApiRoutes 常量, 禁止散落硬编码路径;
/// 2) 统一通过 EnvParam.BuildUrl 生成绝对地址;
/// 3) 文件作用域 namespace.
/// </summary>
public sealed class ZxUserInfoClientMaui : IZxUserInfoClient
{
    private readonly HttpClient _http;
    private readonly JsonSerializerOptions _json = new() { PropertyNameCaseInsensitive = true };

    public ZxUserInfoClientMaui(HttpClient http) => _http = http;

    /// <summary>使用 Bearer 访问网关 UserInfo 端点.</summary>
    public async Task<ZxUserInfoDto?> GetAsync(EnvParam env, string accessToken, CancellationToken ct = default)
    {
        // ★ 使用 BuildUrl 与 ConnectUserInfoPath 常量
        var url = env.BuildUrl(env.ZxAuthenticationGatewayApiHost, ZxConstant.ConnectUserInfoPath);

        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.Authorization = new AuthenticationHeaderValue(ZxConstant.BearerTokenType, accessToken);

        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return null;

        var json = await resp.Content.ReadAsStringAsync(ct);
        return JsonSerializer.Deserialize<ZxUserInfoDto>(json, _json);
    }

    /// <summary>MAUI 不走浏览器 Cookie.</summary>
    public Task<ZxUserInfoDto?> GetByCookieAsync(EnvParam env, CancellationToken ct = default)
        => Task.FromResult<ZxUserInfoDto?>(null);

    /// <summary>可选: 通知网关清服务端会话; 对浏览器 Cookie 无影响.</summary>
    public async Task<bool> LogoutByCookieAsync(EnvParam env, CancellationToken ct = default)
    {
        // ★ 使用 BuildUrl 与 AuthenticationLogoutPath 常量
        var url = env.BuildUrl(env.ZxAuthenticationGatewayApiHost, ZxConstant.AuthenticationLogoutPath.TrimStart('/'));
        using var req = new HttpRequestMessage(HttpMethod.Post, url);

        using var resp = await _http.SendAsync(req, ct);
        return resp.IsSuccessStatusCode;
    }
}
