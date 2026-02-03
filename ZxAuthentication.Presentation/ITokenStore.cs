using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace ZxAuthentication.Presentation;


public interface ITokenStore
{
    Task SaveAsync(string accessToken, string? refreshToken, DateTimeOffset expiresAt);
    Task<(string? accessToken, string? refreshToken, DateTimeOffset? expiresAt)> LoadAsync();
    Task ClearAsync();
}
 