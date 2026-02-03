// File: Library/ZxAuthentication.Adapter.Maui/WindowsLoopbackRedirectBroker.cs
// SpaceName.ClassName
// ZxAuthentication.Adapter.Maui.Platforms.Windows.WindowsLoopbackRedirectBroker

namespace ZxAuthentication.Adapter.Maui.Platforms.Windows;

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.WebUtilities;
using ZxAuthentication.Contract;
using ZxEnvironment;

/// <summary>
/// Windows 使用 127.0.0.1:39211 回环监听接收授权回调。
/// - 启动时先绑定端口, 再打开系统浏览器;
/// - 首个有效 GET 将解析 code/state/error 并返回完成页;
/// - 失败会返回明确错误, 便于诊断端口冲突等问题。
/// </summary>
public sealed class WindowsLoopbackRedirectBroker : IRedirectBroker, IDisposable
{
    private readonly EnvParam _env;
    private TcpListener? _listener;
    private TaskCompletionSource<RedirectResult>? _tcs;
    private CancellationTokenSource? _acceptLoopCts;
    private readonly int _port;

    public WindowsLoopbackRedirectBroker(EnvParam env)
    {
        _env = env;
        var uri = new Uri(ZxConstant.WindowsLoopbackBrowser);
        _port = uri.Port; // 39211
    }

    /// <summary>发起授权重定向; 启动回环监听并打开系统浏览器。</summary>
    public Task<Result<bool>> StartAuthorizeRedirectAsync(RedirectRequest request, CancellationToken cancellationToken)
    {
        try
        {
            // 1) 启动监听, 如端口被占用将抛出 SocketException
            StartListener();

            // 2) 构造授权地址并打开浏览器
            var startUrl = BuildAuthorizeUrl(request);
            Debug.WriteLine($"[WindowsLoopbackRedirectBroker] listening on {ZxConstant.WindowsLoopbackBrowserHost} {_port}, redirect to: {startUrl}");

            var psi = new ProcessStartInfo(startUrl) { UseShellExecute = true };
            Process.Start(psi);

            return Task.FromResult(Result<bool>.Ok(true));
        }
        catch (SocketException sex)
        {
            StopListener();
            var msg = $"回环端口 {_port} 绑定失败, 可能被占用或被安全软件阻止. SocketErrorCode={sex.SocketErrorCode}";
            return Task.FromResult(Result<bool>.Fail(EAuthenticationErrorCode.RedirectFailed, msg, sex.Message, null));
        }
        catch (Exception ex)
        {
            StopListener();
            return Task.FromResult(Result<bool>.Fail(EAuthenticationErrorCode.RedirectFailed, "无法启动重定向", ex.Message, null));
        }
    }

    /// <summary>等待浏览器回调一次; 返回 RedirectResult。</summary>
    public async Task<Result<RedirectResult>> WaitForRedirectResultAsync(CancellationToken cancellationToken)
    {
        if (_tcs is null)
            return Result<RedirectResult>.Fail(EAuthenticationErrorCode.RedirectFailed, "未发起授权", null, null);

        using var reg = cancellationToken.Register(() => _tcs.TrySetException(new OperationCanceledException()));

        try
        {
            var rr = await _tcs.Task.ConfigureAwait(false);
            return Result<RedirectResult>.Ok(rr);
        }
        catch (OperationCanceledException)
        {
            return Result<RedirectResult>.Fail(EAuthenticationErrorCode.CanceledByUser, "操作已取消", null, null);
        }
        catch (Exception ex)
        {
            return Result<RedirectResult>.Fail(EAuthenticationErrorCode.Unexpected, "回调解析异常", ex.Message, null);
        }
        finally
        {
            StopListener();
        }
    }

    /// <summary>启动 TcpListener 并进入接收循环。</summary>
    private void StartListener()
    {
        StopListener(); // 幂等

        _tcs = new TaskCompletionSource<RedirectResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        _acceptLoopCts = new CancellationTokenSource();

        _listener = new TcpListener(IPAddress.Loopback, _port);
        _listener.Start(); // 如端口被占用将抛出 SocketException

        _ = Task.Run(() => AcceptLoopAsync(_acceptLoopCts.Token));
    }

    /// <summary>停止监听并释放资源。</summary>
    private void StopListener()
    {
        try { _acceptLoopCts?.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        _listener = null;
        _acceptLoopCts = null;
    }

    /// <summary>接收并处理一次 HTTP 请求; 支持 /focus 与忽略 /favicon.ico。</summary>
    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener != null)
        {
            TcpClient? client = null;
            try
            {
                client = await _listener!.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                using var stream = client.GetStream();
                using var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };

                var requestLine = await reader.ReadLineAsync().ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(requestLine))
                {
                    await WriteResponseAsync(writer, 400, "Bad Request", "Invalid request.").ConfigureAwait(false);
                    continue;
                }

                string? line;
                while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync().ConfigureAwait(false))) { /* skip headers */ }

                var parts = requestLine.Split(' ');
                var method = parts.Length >= 1 ? parts[0].ToUpperInvariant() : "GET";
                var target = parts.Length >= 2 ? parts[1] : "/";

                if (target.StartsWith("/favicon", StringComparison.OrdinalIgnoreCase))
                {
                    await WriteResponseAsync(writer, 204, "No Content", string.Empty).ConfigureAwait(false);
                    continue;
                }

                if (method == "POST" && target.Equals("/focus", StringComparison.OrdinalIgnoreCase))
                {
                    await WriteResponseAsync(writer, 200, "OK", "ok").ConfigureAwait(false);
                    continue;
                }
                
                var fullUri = $"{ZxConstant.WindowsLoopbackBrowserHost}{_port}{target}";
                var uri = new Uri(fullUri);

                var qs = QueryHelpers.ParseQuery(uri.Query);
                var rr = new RedirectResult
                {
                    CanceledByUser = false,
                    AuthorizationCode = qs.TryGetValue("code", out var v0) ? v0.ToString() : null,
                    State = qs.TryGetValue("state", out var v1) ? v1.ToString() : null,
                    Error = qs.TryGetValue("error", out var v2) ? v2.ToString() : null,
                    ErrorDescription = qs.TryGetValue("error_description", out var v3) ? v3.ToString() : null
                };

                await WriteResponseAsync(writer, 200, "OK", BuildDoneHtml(!string.IsNullOrWhiteSpace(rr.AuthorizationCode))).ConfigureAwait(false);

                _tcs?.TrySetResult(rr);
                break;
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                try
                {
                    if (client?.Connected == true)
                    {
                        using var writer = new StreamWriter(client.GetStream(), new UTF8Encoding(false)) { NewLine = "\r\n", AutoFlush = true };
                        await WriteResponseAsync(writer, 500, "Internal Server Error", WebUtility.HtmlEncode(ex.Message)).ConfigureAwait(false);
                    }
                }
                catch { }
            }
            finally
            {
                try { client?.Close(); } catch { }
            }
        }
    }

    /// <summary>输出最小 HTTP 响应。</summary>
    private static Task WriteResponseAsync(StreamWriter writer, int code, string reason, string bodyHtml)
    {
        var bytes = Encoding.UTF8.GetBytes(bodyHtml ?? string.Empty);
        writer.WriteLine($"HTTP/1.1 {code} {reason}");
        writer.WriteLine("Content-Type: text/html; charset=utf-8");
        writer.WriteLine($"Content-Length: {bytes.Length}");
        writer.WriteLine("Connection: close");
        writer.WriteLine();
        writer.Write(bodyHtml);
        return writer.FlushAsync();
    }

    /// <summary>构造授权地址, 使用回环重定向。</summary>
    private string BuildAuthorizeUrl(RedirectRequest r)
    {
        var baseHost = _env.ZxAuthenticationGatewayApiHost.TrimEnd('/');

        string absoluteAuth;
        if (Uri.TryCreate(r.AuthorizationEndpoint, UriKind.Absolute, out _))
        {
            absoluteAuth = r.AuthorizationEndpoint!;
        }
        else
        {
            var path = string.IsNullOrWhiteSpace(r.AuthorizationEndpoint) ? ZxConstant.ConnectAuthorizePath
                     : (r.AuthorizationEndpoint!.StartsWith("/") ? r.AuthorizationEndpoint : "/" + r.AuthorizationEndpoint);
            absoluteAuth = baseHost + path;
        }

        var query = new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = r.ClientId,
            ["redirect_uri"] = ZxConstant.WindowsLoopbackBrowser.TrimEnd('/'),
            ["scope"] = r.Scope,
            ["state"] = r.State,
            ["code_challenge_method"] = r.CodeChallengeMethod ?? "S256",
            ["code_challenge"] = r.CodeChallenge
        };

        if (r.ExtraParameters is { Count: > 0 })
        {
            foreach (var kv in r.ExtraParameters)
                query[kv.Key] = kv.Value;
        }

        return QueryHelpers.AddQueryString(absoluteAuth, query!);
    }

    /// <summary>完成页 HTML。</summary>
    private static string BuildDoneHtml(bool isLogin)
    {
        var titleZh = isLogin ? "登录完成" : "已退出登录";
        var descZh = isLogin ? "可以返回应用继续使用。" : "您已安全登出当前账号。";
        var titleEn = isLogin ? "Sign-in complete" : "Signed out";
        var descEn = isLogin ? "You can now return to the app." : "You have been safely signed out.";

        return $@"
<!doctype html>
<meta charset=""utf-8"">
<title>{titleZh} · {titleEn}</title>
<meta name=""viewport"" content=""width=device-width,initial-scale=1"">
<style>
  :root{{color-scheme:light dark}}
  html,body{{height:100%}}
  body{{margin:0;background:#27272F;color:#fff;display:flex;align-items:center;justify-content:center;font-family:system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;text-align:center;padding:24px}}
  .wrap{{max-width:640px}}
  h2{{margin:0 0 8px 0;font-weight:600}}
  p{{margin:0 0 16px 0;opacity:.9}}
  .row{{display:flex;gap:12px;justify-content:center;margin-top:12px;flex-wrap:wrap}}
  .btn{{border:1px solid rgba(255,255,255,.2);background:transparent;color:#fff;padding:.65rem 1.1rem;border-radius:10px;cursor:pointer;font-size:16px}}
  .btn:hover{{border-color:rgba(255,255,255,.35)}}
  .muted{{opacity:.65;font-size:14px}}
</style>
<div class=""wrap"">
  <h2>{titleZh}</h2>
  <p>{descZh}</p>
  <div class=""row"">
    <button id=""focusBtn"" class=""btn"">切回应用并关闭窗口</button>
    <button id=""closeBtn"" class=""btn"">仅关闭此窗口</button>
  </div>
  <p id=""hint"" class=""muted"">若窗口无法自动关闭,请手动关闭该标签页。</p>

  <h2 style=""margin-top:28px"">{titleEn}</h2>
  <p>{descEn}</p>
</div>
<script>
  (function(){{
    const hint = document.getElementById('hint');
    async function bringToFront(){{ try{{ await fetch('/focus', {{ method:'POST' }}); }}catch(e){{}} }}
    function tryClose(){{ window.close(); setTimeout(function(){{ hint.textContent = '如果窗口未关闭,请手动关闭该标签页。'; }}, 400); }}
    document.getElementById('focusBtn').onclick = async function(){{ await bringToFront(); setTimeout(tryClose, 150); }};
    document.getElementById('closeBtn').onclick = tryClose;
  }})();
</script>";
    }

    public void Dispose() => StopListener();
}
