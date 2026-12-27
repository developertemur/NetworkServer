using System.Collections.Concurrent;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Security.Claims;
using NetworkServer.Services;

namespace NetworkServer.Controllers;

[AllowAnonymous]
public sealed class AccountController : Controller
{
    private static readonly ConcurrentDictionary<string, (int Count, DateTimeOffset Start)> Attempts = new();
    private readonly AdminCredentialService _credentials;

    public AccountController(AdminCredentialService credentials)
    {
        _credentials = credentials;
    }

    [HttpGet]
    public IActionResult Login(string? returnUrl = null)
    {
        ViewBag.ReturnUrl = returnUrl;
        return View();
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(string username, string password, string? returnUrl = null)
    {
        var key = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        if (Attempts.Count > 10_000)
        {
            foreach (var stale in Attempts
                         .Where(item => DateTimeOffset.UtcNow - item.Value.Start > TimeSpan.FromMinutes(1))
                         .Select(item => item.Key)
                         .ToArray())
                Attempts.TryRemove(stale, out _);
        }
        var attempt = Attempts.AddOrUpdate(
            key,
            _ => (1, DateTimeOffset.UtcNow),
            (_, previous) => DateTimeOffset.UtcNow - previous.Start > TimeSpan.FromMinutes(1)
                ? (1, DateTimeOffset.UtcNow)
                : (previous.Count + 1, previous.Start));

        if (attempt.Count > 10)
        {
            Response.StatusCode = StatusCodes.Status429TooManyRequests;
            ModelState.AddModelError("", "Kirish urinishlari ko'p. Bir daqiqadan so'ng qayta urinib ko'ring.");
            ViewBag.ReturnUrl = returnUrl;
            return View();
        }

        if (!_credentials.Verify(username ?? "", password ?? ""))
        {
            ModelState.AddModelError("", "Login yoki parol noto'g'ri.");
            ViewBag.ReturnUrl = returnUrl;
            return View();
        }

        Attempts.TryRemove(key, out _);
        var claims = new[]
        {
            new Claim(ClaimTypes.Name, username ?? ""),
            new Claim(ClaimTypes.Role, "Administrator")
        };
        var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
        await HttpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            new ClaimsPrincipal(identity),
            new AuthenticationProperties
            {
                IsPersistent = true,
                ExpiresUtc = DateTimeOffset.UtcNow.AddHours(8),
                AllowRefresh = true
            });

        return Url.IsLocalUrl(returnUrl)
            ? Redirect(returnUrl!)
            : RedirectToAction("Index", "Home")!;
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        await HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        return RedirectToAction(nameof(Login));
    }
}
