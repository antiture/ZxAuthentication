// File: ZxAuthentication.Adapter.Wasm/ZxUserInfoClientWasm.cs
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.AspNetCore.Components.WebAssembly.Http; // ★ 关键：提供 SetBrowserRequestCredentials 扩展
using ZxAuthentication.Contract;
using ZxEnvironment;
 

namespace ZxAuthentication.Adapter.Wasm;

/// <summary>
/// 基于浏览器的 UserInfo 客户端; 通过 Bearer 或 Cookie 获取当前用户;
/// 本次修改要点:
/// 1) 统一使用 ZxConstant 与 ApiRoutes 常量, 禁止散落硬编码路径;
/// 2) 统一通过 EnvParam.BuildUrl 生成绝对地址, 禁止字符串拼接;
/// 3) 文件作用域 namespace.
/// </summary>
public sealed class ZxUserInfoClientWasm : IZxUserInfoClient
{
    private readonly HttpClient _http;
    private readonly JsonSerializerOptions _json = new() { PropertyNameCaseInsensitive = true };

    public ZxUserInfoClientWasm(HttpClient http) => _http = http;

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

    /// <summary>浏览器 Cookie 兜底获取当前用户.</summary>
    public async Task<ZxUserInfoDto?> GetByCookieAsync(EnvParam env, CancellationToken ct = default)
    {
        // ★ 使用 BuildUrl 与 ApiRoutes.Auth.Me 常量
        var url = env.BuildUrl(env.ZxAuthenticationGatewayApiHost, ApiRoutes.Auth.Me);
        using var req = new HttpRequestMessage(HttpMethod.Get, url);

        // ★ 必须带浏览器凭据, 否则跨站不会发送 Cookie
        req.SetBrowserRequestCredentials(BrowserRequestCredentials.Include);

        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return null;

        var json = await resp.Content.ReadAsStringAsync(ct);
        return JsonSerializer.Deserialize<ZxUserInfoDto>(json, _json);
    }

    /// <summary>浏览器端登出: 必须带凭据, 让浏览器处理 Set-Cookie 删除指令.</summary>
    public async Task<bool> LogoutByCookieAsync(EnvParam env, CancellationToken ct = default)
    {
        // ★ 使用 BuildUrl 与 ZxConstant.AuthenticationLogoutPath 常量
        var url = env.BuildUrl(env.ZxAuthenticationGatewayApiHost, ZxConstant.AuthenticationLogoutPath.TrimStart('/'));
        using var req = new HttpRequestMessage(HttpMethod.Post, url);

        // ★ 关键: credentials: include
        req.SetBrowserRequestCredentials(BrowserRequestCredentials.Include);

        using var resp = await _http.SendAsync(req, ct);
        return resp.IsSuccessStatusCode;
    }
}
