using NetworkServer.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using System.Text.Json.Nodes;

if (args.Length == 1 && args[0] == "--hash-password")
{
    Console.Write("Administrator parolini kiriting: ");
    var password = ReadPassword();
    Console.WriteLine();
    Console.WriteLine(AdminCredentialService.HashPassword(password));
    return;
}
if (args.Length == 1 && args[0] == "--set-admin")
{
    ConfigureAdmin();
    return;
}

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ApplicationName = typeof(Program).Assembly.FullName
});

builder.Configuration.Sources.Clear();
ConfigurationFileSecurity.RestrictToOwner(Path.Combine(builder.Environment.ContentRootPath, "config.json"));
ConfigurationFileSecurity.RestrictToOwner(Path.Combine(builder.Environment.ContentRootPath, "config.json.bak"));
builder.Configuration.AddJsonFile(
    Path.Combine(builder.Environment.ContentRootPath, "config.json"),
    optional: false,
    reloadOnChange: true);
builder.Configuration.AddCommandLine(args);

var realtimeLogService = new RealtimeLogService();
builder.Logging.AddProvider(realtimeLogService);
builder.Services.AddSingleton(realtimeLogService);
var logDirectory = builder.Configuration["Logging:Directory"]
    ?? throw new InvalidOperationException("config.json: Logging:Directory is required.");
var retentionDays = builder.Configuration.GetValue<int?>("Logging:RetentionDays")
    ?? throw new InvalidOperationException("config.json: Logging:RetentionDays is required.");
builder.Logging.AddProvider(new RollingFileLoggerProvider(
    Path.GetFullPath(Path.Combine(builder.Environment.ContentRootPath, logDirectory)),
    retentionDays));

builder.Services.AddControllersWithViews();
builder.Services
    .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Account/Login";
        options.LogoutPath = "/Account/Logout";
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
        options.SlidingExpiration = true;
        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Strict;
        options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    });
builder.Services.AddAuthorization();

builder.Services
    .AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"));

builder.Services.AddSingleton<DnsServer>();
builder.Services.AddSingleton<DhcpServer>();
builder.Services.AddSingleton<GatewayServer>();
builder.Services.AddSingleton<ReverseProxyServer>();
builder.Services.AddSingleton<PcapLoggerService>();
builder.Services.AddSingleton<ConfigurationService>();
builder.Services.AddSingleton<NetworkInterfaceService>();
builder.Services.AddSingleton<AdminCredentialService>();
builder.Services.AddSingleton<DiagnosticsService>();
builder.Services.AddHostedService<NetworkHostedService>();

var app = builder.Build();

_ = app.Services.GetRequiredService<AdminCredentialService>();

app.Services.GetRequiredService<ReverseProxyServer>().ValidateConfiguration();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.MapReverseProxy();

app.Run();

static string ReadPassword()
{
    var password = new System.Text.StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
            break;
        if (key.Key == ConsoleKey.Backspace && password.Length > 0)
        {
            password.Length--;
            continue;
        }
        if (!char.IsControl(key.KeyChar))
            password.Append(key.KeyChar);
    }

    if (password.Length < 12)
        throw new InvalidOperationException("Parol kamida 12 ta belgidan iborat bo'lishi kerak.");
    return password.ToString();
}

static void ConfigureAdmin()
{
    var configPath = Path.Combine(Directory.GetCurrentDirectory(), "config.json");
    if (!File.Exists(configPath))
        throw new FileNotFoundException("config.json topilmadi.", configPath);

    Console.Write("Administrator login [admin]: ");
    var username = Console.ReadLine();
    if (string.IsNullOrWhiteSpace(username))
        username = "admin";

    Console.Write("Yangi parol (kamida 12 belgi): ");
    var password = ReadPassword();
    Console.WriteLine();
    Console.Write("Parolni qayta kiriting: ");
    var confirmation = ReadPassword();
    Console.WriteLine();
    if (!string.Equals(password, confirmation, StringComparison.Ordinal))
        throw new InvalidOperationException("Parollar mos kelmadi.");

    var root = JsonNode.Parse(File.ReadAllText(configPath)) as JsonObject
        ?? throw new InvalidDataException("config.json JSON obyekt bo'lishi kerak.");
    root["Admin"] = new JsonObject
    {
        ["Username"] = username,
        ["PasswordHash"] = AdminCredentialService.HashPassword(password)
    };

    File.Copy(configPath, configPath + ".bak", true);
    ConfigurationFileSecurity.RestrictToOwner(configPath + ".bak");
    var tempPath = configPath + ".tmp";
    var options = new FileStreamOptions
    {
        Mode = FileMode.Create,
        Access = FileAccess.Write,
        Share = FileShare.None
    };
    if (OperatingSystem.IsLinux())
        options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    using (var stream = new FileStream(tempPath, options))
        System.Text.Json.JsonSerializer.Serialize(
            stream,
            root,
            new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
    File.Move(tempPath, configPath, true);
    ConfigurationFileSecurity.RestrictToOwner(configPath);
    Console.WriteLine("Administrator sozlamalari config.json ga saqlandi.");
}
