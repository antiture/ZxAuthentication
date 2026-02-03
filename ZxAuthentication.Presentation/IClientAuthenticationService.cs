using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace ZxAuthentication.Presentation;

public interface IClientAuthenticationService
{
    Task StartLoginAsync(string provider);
    Task<bool> ExchangeCodeAsync(string code);
}