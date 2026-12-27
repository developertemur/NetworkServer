namespace NetworkServer.Services;

public static class ConfigurationFileSecurity
{
    public static void RestrictToOwner(string path)
    {
        if (OperatingSystem.IsLinux() && File.Exists(path))
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }
}
