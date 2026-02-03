using ZxBase;
using ZxBase.Broadcaster;

namespace ZxAuthentication.Presentation;

public class ZxAuthenticationUserState
{
    private readonly BroadcasterBase _broadcaster;

    public bool IsAuthenticated { get; private set; }
    public string? Id { get; private set; }
    public string? UserName { get; private set; }
    public string? Provider { get; private set; }
    public string? UserId { get; private set; }
    public string? AvatarUrl { get; private set; }  // ✅ 头像信息
    public string? Email { get; private set; }       // ✅ 邮箱信息

    /// <summary>当前用户的快照视图;用于兼容旧代码读取 User 属性.</summary>
    public ZxUserInfo User => new ZxUserInfo
    {
        Id = Id,
        Name = UserName,
        Email = Email,
        Provider = Provider,
        IsAuthenticated = IsAuthenticated,
        Avatar = AvatarUrl
    };

    public ZxAuthenticationUserState(BroadcasterBase broadcaster)
    {
        _broadcaster = broadcaster;
    }

   

    /// <summary>以完整 ZxUserInfo 更新用户;用于标准流程.</summary>
    public void SetUser(ZxUserInfo user)
    {
        IsAuthenticated = user.IsAuthenticated;
        UserName = user.Name;
        Id = user.Id;
        Email = user.Email;
        Provider = user.Provider;
        UserId = user.Id;
        AvatarUrl = user.Avatar; // ✅ 设置头像
        _broadcaster.Broadcast(BroadcasterEvents.AuthStateChanged);
    }

    /// <summary>清空用户状态并广播;用于登出后回到哨兵态.</summary>
    public void Logout()
    {
        UserName = null;
        Provider = null;
        Id = null;
        Email = null;
        UserId = null;
        AvatarUrl = null;
        IsAuthenticated = false;
        _broadcaster.Broadcast(BroadcasterEvents.AuthStateChanged);
    }
}
