// SpaceName.ClassName
// ZxAuthentication.Gateway.Client.AuthenticationGatewayIdentityProvider

using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using ZxAuthentication.Contract;
using ZxBase;
using ZxEnvironment;

namespace ZxAuthentication.Gateway.Client;

/// <summary>IIdentityProvider 的网关客户端实现;负责令牌交换·刷新·吊销.</summary>
public sealed class AuthenticationGatewayIdentityProvider : IIdentityProvider
{
    private readonly IHttpClientFactory _httpFactory;
    private readonly AuthenticationOptions _options;

    /// <summary>构造;注入 HttpClient 工厂与选项.</summary>
    public AuthenticationGatewayIdentityProvider(
        IHttpClientFactory httpFactory,
        Microsoft.Extensions.Options.IOptions<AuthenticationOptions> options)
    {
        _httpFactory = httpFactory;
        _options = options.Value;
    }

    /// <summary>用授权码交换令牌;成功后尽力拉取用户信息.</summary>
    public async Task<Result<(AccessToken AccessToken, RefreshToken RefreshToken, ZxUserInfo User)>> ExchangeCodeAsync(
        string authorizationCode,
        string codeVerifier,
        CancellationToken cancellationToken)
    {
        try
        {
            var client = _httpFactory.CreateClient(_options.GatewayHttpClientName);
            var tokenUri = new Uri(client.BaseAddress!, _options.TokenEndpoint ?? ZxConstant.ConnectTokenPath);

            using var content = new FormUrlEncodedContent(new[]
            {
                new KeyValuePair<string,string>("grant_type","authorization_code"),
                new KeyValuePair<string,string>("code", authorizationCode),
                new KeyValuePair<string,string>("redirect_uri", _options.CallbackUri),
                new KeyValuePair<string,string>("client_id", _options.ClientId ?? string.Empty),
                new KeyValuePair<string,string>("code_verifier", codeVerifier)
            });

            using var resp = await client.PostAsync(tokenUri, content, cancellationToken).ConfigureAwait(false);
            var body = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return Result<(AccessToken, RefreshToken, ZxUserInfo)>.Fail(
                    EAuthenticationErrorCode.Unauthorized, "令牌交换失败", body, null);
            }

            var json = JsonDocument.Parse(body).RootElement;

            var accessToken = new AccessToken
            {
                Value = json.TryGetProperty("access_token", out var at) ? at.GetString() : null,
                TokenType = json.TryGetProperty("token_type", out var tt) ? tt.GetString() ?? ZxConstant.BearerTokenType : ZxConstant.BearerTokenType,
                Scope = json.TryGetProperty("scope", out var sc) ? sc.GetString() : null,
                IdToken = json.TryGetProperty("id_token", out var idt) ? idt.GetString() : null,
                ExpiresAtUtc = DateTimeOffset.UtcNow.AddSeconds(json.TryGetProperty("expires_in", out var ei) ? ei.GetInt32() : 3600)
            };

            var refreshToken = new RefreshToken
            {
                Value = json.TryGetProperty("refresh_token", out var rt) ? rt.GetString() : null,
                ExpiresAtUtc = null
            };

            // 拉取用户信息,优先后端聚合 /authentication/me, 失败则退回 /connect/userinfo
            var user = await TryGetUserAsync(client, accessToken.Value!, cancellationToken).ConfigureAwait(false);

            // 确保返回至少是一个有效认证用户
            user ??= new ZxUserInfo
            {
                IsAuthenticated = true,
                Provider = "oidc",
                Name = json.TryGetProperty("username", out var un) ? un.GetString() : "signed-in"
            };

            return Result<(AccessToken, RefreshToken, ZxUserInfo)>.Ok((accessToken, refreshToken, user));
        }
        catch (OperationCanceledException)
        {
            return Result<(AccessToken, RefreshToken, ZxUserInfo)>.Fail(EAuthenticationErrorCode.CanceledByUser, "操作已取消", null, null);
        }
        catch (Exception ex)
        {
            return Result<(AccessToken, RefreshToken, ZxUserInfo)>.Fail(EAuthenticationErrorCode.Unexpected, "交换异常", ex.Message, null);
        }
    }

    /// <summary>用刷新令牌获取新的访问令牌.</summary>
    public async Task<Result<AccessToken>> RefreshAsync(RefreshToken refreshToken, CancellationToken cancellationToken)
    {
        try
        {
            var client = _httpFactory.CreateClient(_options.GatewayHttpClientName);
            var tokenUri = new Uri(client.BaseAddress!, _options.TokenEndpoint ?? ZxConstant.ConnectTokenPath);

            using var content = new FormUrlEncodedContent(new[]
            {
                new KeyValuePair<string,string>("grant_type","refresh_token"),
                new KeyValuePair<string,string>("refresh_token", refreshToken.Value ?? string.Empty),
                new KeyValuePair<string,string>("client_id", _options.ClientId ?? string.Empty)
            });

            using var resp = await client.PostAsync(tokenUri, content, cancellationToken).ConfigureAwait(false);
            var body = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return Result<AccessToken>.Fail(EAuthenticationErrorCode.RefreshFailed, "刷新失败", body, null);
            }

            var json = JsonDocument.Parse(body).RootElement;
            var accessToken = new AccessToken
            {
                Value = json.TryGetProperty("access_token", out var at) ? at.GetString() : null,
                TokenType = json.TryGetProperty("token_type", out var tt) ? tt.GetString() ?? ZxConstant.BearerTokenType : ZxConstant.BearerTokenType,
                Scope = json.TryGetProperty("scope", out var sc) ? sc.GetString() : null,
                IdToken = json.TryGetProperty("id_token", out var idt) ? idt.GetString() : null,
                ExpiresAtUtc = DateTimeOffset.UtcNow.AddSeconds(json.TryGetProperty("expires_in", out var ei) ? ei.GetInt32() : 3600)
            };

            return Result<AccessToken>.Ok(accessToken);
        }
        catch (OperationCanceledException)
        {
            return Result<AccessToken>.Fail(EAuthenticationErrorCode.CanceledByUser, "操作已取消", null, null);
        }
        catch (Exception ex)
        {
            return Result<AccessToken>.Fail(EAuthenticationErrorCode.Unexpected, "刷新异常", ex.Message, null);
        }
    }

    /// <summary>吊销令牌;任一为空时忽略对应参数.</summary>
    public async Task<Result<bool>> RevokeAsync(AccessToken? accessToken, RefreshToken? refreshToken, CancellationToken cancellationToken)
    {
        try
        {
            var client = _httpFactory.CreateClient(_options.GatewayHttpClientName);
            var revokeUri = new Uri(client.BaseAddress!, _options.LogoutEndpoint ?? ZxConstant.ConnectRevocationPath);

            // 优先吊销刷新令牌;若无则尝试吊销访问令牌
            var tokenValue = refreshToken?.Value ?? accessToken?.Value;
            if (string.IsNullOrWhiteSpace(tokenValue))
            {
                return Result<bool>.Ok(true);
            }

            using var content = new FormUrlEncodedContent(new[]
            {
                new KeyValuePair<string,string>("token", tokenValue!),
                new KeyValuePair<string,string>("client_id", _options.ClientId ?? string.Empty)
            });

            using var resp = await client.PostAsync(revokeUri, content, cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                var detail = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                return Result<bool>.Fail(EAuthenticationErrorCode.Unexpected, "吊销失败", detail, null);
            }

            return Result<bool>.Ok(true);
        }
        catch (OperationCanceledException)
        {
            return Result<bool>.Fail(EAuthenticationErrorCode.CanceledByUser, "操作已取消", null, null);
        }
        catch (Exception ex)
        {
            return Result<bool>.Fail(EAuthenticationErrorCode.Unexpected, "吊销异常", ex.Message, null);
        }
    }

    /// <summary>尝试通过网关获取用户信息;先 /authentication/me 再 /connect/userinfo.</summary>
    private static async Task<ZxUserInfo?> TryGetUserAsync(HttpClient client, string accessToken, CancellationToken ct)
    {
        // 尝试 /authentication/me
        var meUri = new Uri(client.BaseAddress!, ZxConstant.AuthenticationMePath);
        using var req1 = new HttpRequestMessage(HttpMethod.Get, meUri);
        req1.Headers.Authorization = new AuthenticationHeaderValue(ZxConstant.BearerTokenType, accessToken);
        try
        {
            using var resp1 = await client.SendAsync(req1, ct).ConfigureAwait(false);
            if (resp1.IsSuccessStatusCode)
            {
                var json1 = await resp1.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                var u1 = JsonSerializer.Deserialize<ZxUserInfo>(json1, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                if (u1 is not null) return u1;
            }
        }
        catch { }

        // 退回 /connect/userinfo
        var uiUri = new Uri(client.BaseAddress!, ZxConstant.ConnectUserInfoPath);
        using var req2 = new HttpRequestMessage(HttpMethod.Get, uiUri);
        req2.Headers.Authorization = new AuthenticationHeaderValue(ZxConstant.BearerTokenType, accessToken);
        try
        {
            using var resp2 = await client.SendAsync(req2, ct).ConfigureAwait(false);
            if (!resp2.IsSuccessStatusCode) return null;
            using var doc = JsonDocument.Parse(await resp2.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
            var root = doc.RootElement;
            return new ZxUserInfo
            {
                Id = root.TryGetProperty("sub", out var sub) ? sub.GetString() : null,
                Name = root.TryGetProperty("name", out var name) ? name.GetString() : null,
                Email = root.TryGetProperty("email", out var email) ? email.GetString() : null,
                Provider = "oidc",
                IsAuthenticated = true,
                Avatar = null
            };
        }
        catch { return null; }
    }
}
