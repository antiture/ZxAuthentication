using ZxDto;
using ZxBase;

namespace ZxAuthentication.Presentation;

//public class ZxAuthenticationHttpService
//{
//    private readonly IAuthBridge _auth;

//    public ZxAuthenticationHttpService(IAuthBridge auth)
//    {
//        _auth = auth;
//    }

//    public async Task<ZxUserInfo?> GetCurrentUserAsync()
//    {
//        try
//        {
//            // ★ /authentication/me 返回裸 JSON, 直接反序列化
//            var user = await _auth.GetJsonAsync<ZxUserInfo>("authentication/me");
//            return user;
//        }
//        catch (Exception ex)
//        {
//            Console.WriteLine("❌ GetCurrentUserAsync: " + ex.Message);
//            return null;
//        }
//    }

//    public async Task LogoutAsync()
//    {
//        try
//        {
//            await _auth.PostAsync("authentication/logout", new { });
//        }
//        catch (Exception ex)
//        {
//            Console.WriteLine("❌ LogoutAsync: " + ex.Message);
//        }
//    }
//}
