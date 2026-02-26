using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using OpenIddict.Validation.AspNetCore;
using OpenIddictServer.DTO;
using OpenIddictServer.IdentityServer;
using System.Security.Claims;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace OpenIddictServer.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class TokenController : ControllerBase
    {
        private readonly UserManager<ApplicationUser> _userManager;

        public TokenController(UserManager<ApplicationUser> userManager)
        {
            _userManager = userManager;
        }

        //[HttpPost("connect")]
        //[Consumes("application/x-www-form-urlencoded")]
        //public async Task<IActionResult> Exchange()
        //{
        //    var request = HttpContext.GetOpenIddictServerRequest();
        //    if (request == null)
        //        return BadRequest("Request is null");

        //    // 🔹 Password grant
        //    if (request.IsPasswordGrantType())
        //    {
        //        var user = await _userManager.FindByNameAsync(request.Username);
        //        if (user == null || !await _userManager.CheckPasswordAsync(user, request.Password))
        //            return Forbid();

        //        var identity = new ClaimsIdentity(
        //            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        //        identity.AddClaim(ClaimTypes.NameIdentifier, user.Id);
        //        identity.AddClaim(ClaimTypes.Name, user.UserName);

        //        var principal = new ClaimsPrincipal(identity);
        //        principal.SetScopes(new[]
        //        {
        //    OpenIddictConstants.Scopes.OpenId,
        //    OpenIddictConstants.Scopes.OfflineAccess
        //});

        //        return SignIn(principal,
        //            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        //    }

        //    // 🔹 Refresh token grant
        //    if (request.IsRefreshTokenGrantType())
        //    {
        //        var result = await HttpContext.AuthenticateAsync(
        //            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        //        if (!result.Succeeded)
        //            return Forbid();

        //        return SignIn(result.Principal,
        //            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        //    }

        //    return BadRequest("Unsupported grant type");
        //}


        [HttpPost("connect")]
        public async Task<IActionResult> ExchangeJson()  // ← no parameters at all
        {
            // Read from form (after middleware rewrites JSON → form-encoded)
            var form = await Request.ReadFormAsync();

            var parameters = new Dictionary<string, StringValues>();

            if (form.TryGetValue("grant_type", out var grantType))
                parameters["grant_type"] = grantType;
            if (form.TryGetValue("username", out var username))
                parameters["username"] = username;
            if (form.TryGetValue("password", out var password))
                parameters["password"] = password;
            if (form.TryGetValue("refresh_token", out var refreshToken))
                parameters["refresh_token"] = refreshToken;
            if (form.TryGetValue("scope", out var scope))
                parameters["scope"] = scope;

            var request = new OpenIddictRequest(parameters);
            HttpContext.Items[typeof(OpenIddictRequest).FullName!] = request;

            if (request.IsPasswordGrantType())
            {
                var user = await _userManager.FindByNameAsync(request.Username);
                if (user == null || !await _userManager.CheckPasswordAsync(user, request.Password))
                    return Forbid();

                var identity = new ClaimsIdentity(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

                // ✅ OpenIddict requires sub claim with destination
                identity.AddClaim(new Claim(OpenIddictConstants.Claims.Subject, user.Id)
                    .SetDestinations(OpenIddictConstants.Destinations.AccessToken));

                identity.AddClaim(new Claim(OpenIddictConstants.Claims.Name, user.UserName)
                    .SetDestinations(OpenIddictConstants.Destinations.AccessToken));

                var principal = new ClaimsPrincipal(identity);

                principal.SetScopes(new[]
                {
        OpenIddictConstants.Scopes.OpenId,
        OpenIddictConstants.Scopes.OfflineAccess
    });

                return SignIn(principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            }

            if (request.IsRefreshTokenGrantType())
            {
                var result = await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
                if (!result.Succeeded)
                    return Forbid();

                return SignIn(result.Principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
            }

            return BadRequest("Unsupported grant type");
        }

        // 🔹 Example Secure API
        [Authorize(AuthenticationSchemes = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme)]
        [HttpGet(nameof(GetSecureData))]
        public IActionResult GetSecureData()
        {
            return Ok($"Hello {User.Identity.Name}, this is secure data!");
        }
    }
}
