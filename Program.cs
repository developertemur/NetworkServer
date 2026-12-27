using NetworkServer.Services;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ApplicationName = typeof(Program).Assembly.FullName
});

builder.Configuration.Sources.Clear();
builder.Configuration.AddJsonFile(
    Path.Combine(builder.Environment.ContentRootPath, "config.json"),
    optional: false,
    reloadOnChange: true);
builder.Configuration.AddCommandLine(args);

var realtimeLogService = new RealtimeLogService();
builder.Logging.AddProvider(realtimeLogService);
builder.Services.AddSingleton(realtimeLogService);

builder.Services.AddControllersWithViews();

builder.Services
    .AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"));

builder.Services.AddSingleton<DnsServer>();
builder.Services.AddSingleton<DhcpServer>();
builder.Services.AddSingleton<GatewayServer>();
builder.Services.AddSingleton<ReverseProxyServer>();
builder.Services.AddSingleton<PcapLoggerService>();
builder.Services.AddSingleton<ConfigurationService>();
builder.Services.AddHostedService<NetworkHostedService>();

var app = builder.Build();

var gatewayServer = app.Services.GetRequiredService<GatewayServer>();
await gatewayServer.ConfigureAsync();
gatewayServer.LogStartup();
app.Services.GetRequiredService<ReverseProxyServer>().ValidateConfiguration();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Home/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseRouting();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.MapReverseProxy();

app.Run();
