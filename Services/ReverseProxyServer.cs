namespace NetworkServer.Services;

public sealed class ReverseProxyServer
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<ReverseProxyServer> _logger;

    public ReverseProxyServer(IConfiguration configuration, ILogger<ReverseProxyServer> logger)
    {
        _configuration = configuration;
        _logger = logger;
    }

    public void ValidateConfiguration()
    {
        var routes = _configuration.GetSection("ReverseProxy:Routes").GetChildren().ToList();
        var clusters = _configuration.GetSection("ReverseProxy:Clusters").GetChildren().ToList();

        if (routes.Count == 0)
            throw new InvalidOperationException("At least one ReverseProxy route is required.");

        foreach (var route in routes)
        {
            var clusterId = route["ClusterId"];
            var hosts = route.GetSection("Match:Hosts").Get<string[]>() ?? [];

            if (string.IsNullOrWhiteSpace(clusterId))
                throw new InvalidOperationException($"ReverseProxy route '{route.Key}' has no ClusterId.");

            if (hosts.Length == 0)
                throw new InvalidOperationException($"ReverseProxy route '{route.Key}' has no host mapping.");

            if (!clusters.Any(cluster => cluster.Key.Equals(clusterId, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException($"ReverseProxy route '{route.Key}' references missing cluster '{clusterId}'.");
        }

        _logger.LogInformation("Reverse proxy configured with {RouteCount} domain routes and {ClusterCount} backend clusters.", routes.Count, clusters.Count);
    }
}