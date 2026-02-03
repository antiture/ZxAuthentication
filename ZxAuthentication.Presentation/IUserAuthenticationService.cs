

using Microsoft.AspNetCore.Http;
using ZxAuthorization;
using ZxBase.Abstractions;
using ZxUserBase;

namespace ZxDevice;
public interface IUserAuthenticationService :ICredentialServiceBase<ZxUserDirectory> 
{ 
}
public class UserAuthenticationService : CredentialServiceBase<ZxUserDirectory>, IUserAuthenticationService
{
    public UserAuthenticationService(IZxPersistenceService<ZxUserDirectory> userDirectoryService): base(userDirectoryService)
    {
    }
} 