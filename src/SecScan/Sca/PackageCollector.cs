using System.Text.Json;
using System.Text.RegularExpressions;
using SecScan.Core;

namespace SecScan.Sca;

public sealed record PackageRef(string Ecosystem, string Name, string Version, bool Direct, string Project);

public sealed class PackageCollector
{
    private static readonly Regex PackageRefAttr = new(
        @"<(?:PackageReference|PackageVersion)\s+(?:Include|Update)\s*=\s*""(?<name>[^""]+)""[^>]*?Version\s*=\s*""(?<ver>[^""]+)""",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex PackageRefChild = new(
        @"<PackageReference\s+Include\s*=\s*""(?<name>[^""]+)""\s*>\s*<Version>(?<ver>[^<]+)</Version>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex TargetFramework = new(@"<TargetFrameworks?>(?<tf>[^<]+)</TargetFrameworks?>", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public List<PackageRef> Packages { get; } = new();
    public List<(string Project, string Framework, int Line)> Frameworks { get; } = new();

    public void Collect(SourceFiles files)
    {
        foreach (var proj in files.WithExtension(".csproj", ".fsproj", ".vbproj", ".props"))
        {
            var text = files.Read(proj);
            var rel = files.Relative(proj);
            var direct = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            foreach (Match m in PackageRefAttr.Matches(text)) direct[m.Groups["name"].Value] = m.Groups["ver"].Value;
            foreach (Match m in PackageRefChild.Matches(text)) direct[m.Groups["name"].Value] = m.Groups["ver"].Value;
            foreach (var (n, v) in direct)
                if (!v.Contains("$(")) Packages.Add(new PackageRef("NuGet", n, v.Trim('[', ']', '(', ')'), true, rel));

            foreach (Match m in TargetFramework.Matches(text))
            {
                var line = text.AsSpan(0, m.Index).Count('\n') + 1;
                foreach (var tf in m.Groups["tf"].Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    Frameworks.Add((rel, tf, line));
            }

            // Restored graph contains the transitive closure actually used at runtime.
            var assets = Path.Combine(Path.GetDirectoryName(proj)!, "obj", "project.assets.json");
            if (File.Exists(assets)) ReadAssets(assets, rel, direct);
        }

        foreach (var lockFile in files.Files.Where(f => Path.GetFileName(f).Equals("package-lock.json", StringComparison.OrdinalIgnoreCase)))
            ReadNpmLock(lockFile, files.Relative(lockFile));

        foreach (var pkgJson in files.Files.Where(f => Path.GetFileName(f).Equals("package.json", StringComparison.OrdinalIgnoreCase)))
        {
            if (File.Exists(Path.Combine(Path.GetDirectoryName(pkgJson)!, "package-lock.json"))) continue;
            ReadPackageJson(pkgJson, files.Relative(pkgJson));
        }

        var dedup = Packages
            .GroupBy(p => (p.Ecosystem, Name: p.Name.ToLowerInvariant(), p.Version, p.Project))
            .Select(g => g.OrderByDescending(p => p.Direct).First())
            .ToList();
        Packages.Clear();
        Packages.AddRange(dedup);
    }

    private void ReadAssets(string path, string project, Dictionary<string, string> direct)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (!doc.RootElement.TryGetProperty("libraries", out var libs)) return;
            foreach (var lib in libs.EnumerateObject())
            {
                if (!lib.Value.TryGetProperty("type", out var type) || type.GetString() != "package") continue;
                var parts = lib.Name.Split('/');
                if (parts.Length != 2) continue;
                if (direct.ContainsKey(parts[0])) continue;
                Packages.Add(new PackageRef("NuGet", parts[0], parts[1], false, project));
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"project.assets.json okunamadı: {path}: {ex.Message}");
        }
    }

    private void ReadNpmLock(string path, string rel)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (!doc.RootElement.TryGetProperty("packages", out var pkgs)) return;
            HashSet<string> directNames = new(StringComparer.Ordinal);
            if (pkgs.TryGetProperty("", out var rootPkg))
                foreach (var section in new[] { "dependencies", "devDependencies" })
                    if (rootPkg.TryGetProperty(section, out var deps))
                        foreach (var d in deps.EnumerateObject()) directNames.Add(d.Name);

            foreach (var p in pkgs.EnumerateObject())
            {
                if (string.IsNullOrEmpty(p.Name) || !p.Value.TryGetProperty("version", out var ver)) continue;
                var idx = p.Name.LastIndexOf("node_modules/", StringComparison.Ordinal);
                var name = idx >= 0 ? p.Name[(idx + "node_modules/".Length)..] : p.Name;
                Packages.Add(new PackageRef("npm", name, ver.GetString() ?? "", directNames.Contains(name), rel));
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"package-lock.json okunamadı: {path}: {ex.Message}");
        }
    }

    private void ReadPackageJson(string path, string rel)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            foreach (var section in new[] { "dependencies", "devDependencies" })
            {
                if (!doc.RootElement.TryGetProperty(section, out var deps)) continue;
                foreach (var d in deps.EnumerateObject())
                {
                    var v = Regex.Match(d.Value.GetString() ?? "", @"\d+(\.\d+){0,2}(-[\w\.]+)?").Value;
                    if (v.Length > 0) Packages.Add(new PackageRef("npm", d.Name, v, true, rel));
                }
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"package.json okunamadı: {path}: {ex.Message}");
        }
    }
}

public static class VersionComparer
{
    public static int Compare(string a, string b)
    {
        var (an, ap) = Split(a);
        var (bn, bp) = Split(b);
        for (var i = 0; i < Math.Max(an.Length, bn.Length); i++)
        {
            var x = i < an.Length ? an[i] : 0;
            var y = i < bn.Length ? bn[i] : 0;
            if (x != y) return x.CompareTo(y);
        }
        if (ap == bp) return 0;
        if (ap.Length == 0) return 1;
        if (bp.Length == 0) return -1;
        return string.Compare(ap, bp, StringComparison.OrdinalIgnoreCase);
    }

    private static (long[] Nums, string Pre) Split(string v)
    {
        v = v.Trim().TrimStart('v', 'V');
        var plus = v.IndexOf('+');
        if (plus >= 0) v = v[..plus];
        var dash = v.IndexOf('-');
        var pre = dash >= 0 ? v[(dash + 1)..] : "";
        var core = dash >= 0 ? v[..dash] : v;
        var nums = core.Split('.').Select(p => long.TryParse(p, out var n) ? n : 0).ToArray();
        return (nums, pre);
    }
}
