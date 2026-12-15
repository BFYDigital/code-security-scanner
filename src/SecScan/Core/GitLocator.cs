namespace SecScan.Core;

/// <summary>
/// git'in mutlak yolunu PATH'ten kendisi bulur. Çıplak "git" ile başlatmak, .NET'in önce çalışma klasörüne bakması
/// nedeniyle taranan repoya konmuş bir "git" dosyasını çalıştırabilir; bu yüzden göreli ve güvenilmeyen klasörler atlanır.
/// </summary>
public static class GitLocator
{
    private static readonly string[] Names = OperatingSystem.IsWindows() ? new[] { "git.exe" } : new[] { "git" };

    /// <summary>Taranan kök ve geçerli klasör dışında, PATH'teki ilk mutlak git yolu; yoksa null.</summary>
    public static string? Find(string root) =>
        Find(Environment.GetEnvironmentVariable("PATH"), new[] { root, Environment.CurrentDirectory });

    public static string? Find(string? pathVariable, IEnumerable<string> untrustedDirs)
    {
        if (string.IsNullOrEmpty(pathVariable)) return null;
        var untrusted = untrustedDirs.Select(Normalize).ToList();
        foreach (var entry in pathVariable.Split(Path.PathSeparator, StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            var dir = entry.Trim('"');
            if (!Path.IsPathFullyQualified(dir)) continue;
            var full = Normalize(dir);
            if (untrusted.Any(u => IsUnder(full, u))) continue;
            foreach (var name in Names)
            {
                var candidate = Path.Combine(dir, name);
                if (File.Exists(candidate)) return candidate;
            }
        }
        return null;
    }

    private static string Normalize(string dir) =>
        Path.TrimEndingDirectorySeparator(Path.GetFullPath(dir));

    private static bool IsUnder(string dir, string parent)
    {
        var cmp = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return dir.Equals(parent, cmp) || dir.StartsWith(parent + Path.DirectorySeparatorChar, cmp);
    }
}
