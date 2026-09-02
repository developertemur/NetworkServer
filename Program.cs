using NetworkServer.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();

builder.Services
    .AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"));

builder.Services.AddSingleton<DnsServer>();
builder.Services.AddSingleton<DhcpServer>();
builder.Services.AddSingleton<GatewayServer>();
builder.Services.AddSingleton<ReverseProxyServer>();
builder.Services.AddSingleton<PcapLoggerService>();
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
