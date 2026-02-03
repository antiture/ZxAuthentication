
using ZxBase.Broadcaster;
using Microsoft.AspNetCore.Components;
 

namespace ZxAuthentication.Presentation;

/// <summary>
/// 用于监听 ZxAuthentication 登录状态变更的组件基类。
/// 自动响应 "UserChanged" 广播事件，并提供用户状态属性。
/// </summary>
public abstract class ZxAuthenticationBroadcasterComponentBase : BroadcasterComponentBase
{ 
    [Inject] protected ZxAuthenticationUserState UserState { get; set; } = default!;
    [Inject] protected BroadcasterBase Broadcaster { get; set; } = default!;

    protected override void HandleEvent(string eventName, object? data)
    {
        if (eventName == BroadcasterEvents.AuthStateChanged)
            InvokeAsync(StateHasChanged);

        base.HandleEvent(eventName, data);
    }

    protected bool IsAuthenticated => UserState.IsAuthenticated;
    protected string? UserName => UserState.UserName;
    protected string? Provider => UserState.Provider;

    public void Dispose()
    {
        Broadcaster.OnEvent -= HandleEvent;
    }
}
