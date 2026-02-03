 
using ZxAuthentication.Contract;
using ZxEnvironment;
using Microsoft.AspNetCore.WebUtilities; 

namespace ZxAuthentication.Adapter.Maui;

/// <summary>
/// 为 MAUI 注入平台相关的 IRedirectBroker 与 AuthenticationOptions。
/// Windows 使用回环; 其它平台使用 zxapp://callback。
/// </summary>
public static class _AuthenticationMauiRegistration
{
 
    /// <summary>注册 IRedirectBroker 与 AuthenticationOptions; 在 MauiProgram.CreateMauiApp() 调用。</summary>
    public static IServiceCollection AddZxAuthenticationAdapterMaui(this IServiceCollection services, EnvParam env)
    {
        //// 保留 EnvParam
        //services.AddSingleton(env);

        //// 注册平台重定向代理
        //services.AddSingleton<IRedirectBroker>(sp => new MauiLoopbackRedirectBroker(env));

        // 注册 UserInfo 客户端
        services.AddHttpClient<ZxUserInfoClientMaui>();
        services.AddScoped<IZxUserInfoClient>(sp => sp.GetRequiredService<ZxUserInfoClientMaui>());

        return services;
    }
}