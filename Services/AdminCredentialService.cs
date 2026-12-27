using System.Security.Cryptography;
using System.Text;

namespace NetworkServer.Services;

public sealed class AdminCredentialService
{
    private const int Iterations = 210_000;
    private const int SaltLength = 16;
    private const int HashLength = 32;

    private readonly string _username;
    private readonly string _passwordHash;

    public AdminCredentialService(IConfiguration configuration)
    {
        _username = configuration["Admin:Username"] ?? "";
        _passwordHash = configuration["Admin:PasswordHash"] ?? "";

        if (string.IsNullOrWhiteSpace(_username) || !IsSupportedHash(_passwordHash))
        {
            throw new InvalidOperationException(
                "Admin sozlamalari noto'g'ri. `dotnet run -- --set-admin` orqali administrator hisobini sozlang.");
        }
    }

    public bool Verify(string username, string password)
    {
        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(username),
                Encoding.UTF8.GetBytes(_username)))
            return false;

        var parts = _passwordHash.Split('$');
        int iterations = int.Parse(parts[1]);
        byte[] salt = Convert.FromBase64String(parts[2]);
        byte[] expected = Convert.FromBase64String(parts[3]);
        byte[] actual = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            expected.Length);

        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    public static string HashPassword(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltLength);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            HashLength);

        return $"pbkdf2-sha256${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    private static bool IsSupportedHash(string value)
    {
        var parts = value.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256" ||
            !int.TryParse(parts[1], out int iterations) ||
            iterations < 100_000 || iterations > 2_000_000)
            return false;

        try
        {
            return Convert.FromBase64String(parts[2]).Length >= SaltLength &&
                Convert.FromBase64String(parts[3]).Length == HashLength;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
