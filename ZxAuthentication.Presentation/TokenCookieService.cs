using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;
using ZxDto;
using ZxEnvironment;

namespace ZxAuthentication.Presentation;

/// <summary>一次性code → 站内Cookie，并复用 Cookie 调用 API。</summary>
public sealed class TokenCookieService
{
    private readonly CookieContainer _cookieContainer;
    private readonly EnvParam _env;

    public TokenCookieService(CookieContainer cookieContainer, EnvParam env)
    {
        _cookieContainer = cookieContainer;
        _env = env;
    }

    public async Task ExchangeCodeForCookieAsync(string code, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(code))
            throw new ArgumentException("Code cannot be null or empty", nameof(code));

        var handler = new HttpClientHandler
        {
            UseCookies = true,
            CookieContainer = _cookieContainer
        };

        using var client = new HttpClient(handler, disposeHandler: true);

        // 按你服务端实现：接收 QueryString 的 code
        var url = $"{_env.ZxAuthenticationGatewayApiHost}{ApiRoutes.Auth.MauiExchange}?code={Uri.EscapeDataString(code)}";
        using var resp = await client.PostAsync(url, content: null, ct);
        resp.EnsureSuccessStatusCode();
    }

    public async Task<string> GetMeAsync(CancellationToken ct = default)
    {
        var handler = new HttpClientHandler
        {
            UseCookies = true,
            CookieContainer = _cookieContainer
        };
        using var client = new HttpClient(handler, disposeHandler: true);

        var url = $"{_env.ZxAuthenticationGatewayApiHost}{ApiRoutes.Auth.Me}";
        return await client.GetStringAsync(url, ct);
    }
    public async Task ExchangeTokenForCookieAsync(string accessToken, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(accessToken))
            throw new ArgumentException("accessToken required", nameof(accessToken));

        var handler = new HttpClientHandler
        {
            UseCookies = true,
            CookieContainer = _cookieContainer
        };
        using var client = new HttpClient(handler, disposeHandler: true);
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{_env.ZxAuthenticationGatewayApiHost}/authentication/cookie/exchange");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);

        using var resp = await client.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
    }
}
