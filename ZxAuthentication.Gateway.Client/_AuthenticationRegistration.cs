 
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using ZxAuthentication.Contract; 
using ZxEnvironment;

namespace ZxAuthentication.Gateway.Client;

public static class _AuthenticationRegistration
{
 
    public static IServiceCollection AddZxGatewayCore(this IServiceCollection services)
    {
        services.AddSingleton<IZxSessionStore, InMemoryZxSessionStore>();
        services.AddSingleton<IZxTicketStore, InMemoryZxTicketStore>();
        return services;
    }
    /// <summary>注册 IIdentityProvider 实现与命名 HttpClient;网关基址由参数指定.</summary>
    public static IServiceCollection AddZxAuthenticationGatewayClient(
        this IServiceCollection services,
        Uri gatewayBaseUri,
        Action<AuthenticationOptions>? configure = null)
    {
        // 命名 HttpClient 指向网关基址
        services.AddHttpClient(ZxConstant.ZxAuthenticationGatewayHttpClient, client =>
        {
            client.BaseAddress = gatewayBaseUri;
        });

        // 使用 Contract 的 AuthenticationOptions 作为选项容器
        services.AddOptions<AuthenticationOptions>()
            .Configure(options =>
            {
                // 默认路径常量,可被外部 configure 覆盖
                options.AuthorizationEndpoint ??= ZxConstant.ConnectAuthorizePath;
                options.TokenEndpoint ??= ZxConstant.ConnectTokenPath;
                options.LogoutEndpoint ??= ZxConstant.ConnectRevocationPath;
                options.CallbackUri ??= ZxConstant.ZxAppCallback;
                options.GatewayHttpClientName = ZxConstant.ZxAuthenticationGatewayHttpClient;
            });

        if (configure is not null)
        {
            services.PostConfigure(configure);
        }

        // 网关客户端实现
        services.AddSingleton<IIdentityProvider, AuthenticationGatewayIdentityProvider>();

        return services;
    }
}
