using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using SecScan.Core;
using YamlDotNet.RepresentationModel;

namespace SecScan.Sca;

/// <param name="Approximate">
/// Sürüm kesin değil: lock dosyası olmadan bir aralıktan (^1.2.3, [1.0,2.0), 8.*) alt sınır alındı.
/// </param>
public sealed record PackageRef(string Ecosystem, string Name, string Version, bool Direct, string Project, bool Approximate = false);

public sealed record ImageRef(string File, string Image, int Line);

public sealed class PackageCollector
{
    private static readonly Regex PackageRefAttr = new(
        @"<(?:PackageReference|PackageVersion)\s+(?:Include|Update)\s*=\s*""(?<name>[^""]+)""[^>]*?Version\s*=\s*""(?<ver>[^""]+)""",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex PackageRefChild = new(
        @"<PackageReference\s+Include\s*=\s*""(?<name>[^""]+)""\s*>\s*<Version>(?<ver>[^<]+)</Version>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex PackageRefNoVersion = new(
        @"<PackageReference\s+Include\s*=\s*""(?<name>[^""]+)""",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex TargetFramework = new(@"<TargetFrameworks?>(?<tf>[^<]+)</TargetFrameworks?>", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex SemverLike = new(@"^\d+\.\d+\.\d+", RegexOptions.Compiled);
    private static readonly Regex FromLine = new(
        @"^\s*FROM\s+(?:--platform=\S+\s+)?(?<img>\S+)(?:\s+AS\s+(?<alias>\S+))?",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.Multiline);

    /// <summary>İstemci tarafı JS kütüphanelerinin dosya başlığındaki sürüm imzaları → npm paket adı.</summary>
    private static readonly (string Npm, Regex Signature)[] ClientLibSignatures =
    {
        ("jquery", new Regex(@"jQuery (?:JavaScript Library )?v(?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("jquery-ui", new Regex(@"jQuery UI - v(?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("jquery-validation", new Regex(@"jQuery Validation Plugin - v(?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("bootstrap", new Regex(@"Bootstrap v(?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("moment", new Regex(@"//! moment\.js\s+//! version : (?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("angular", new Regex(@"@license AngularJS v(?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("handlebars", new Regex(@"@license handlebars v(?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled | RegexOptions.IgnoreCase)),
        ("dompurify", new Regex(@"@license DOMPurify (?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("tinymce", new Regex(@"TinyMCE version (?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("ckeditor4", new Regex(@"timestamp:""[^""]*"",version:""(?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("summernote", new Regex(@"Super simple (?:WYSIWYG|wysiwyg) editor v(?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("select2", new Regex(@"Select2 (?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
        ("datatables.net", new Regex(@"DataTables (?<v>\d+\.\d+\.\d+)", RegexOptions.Compiled)),
    };
    private static readonly Regex LodashVersion = new(@"VERSION\s*=\s*[""'](?<v>\d+\.\d+\.\d+)[""']", RegexOptions.Compiled);

    /// <summary>cdnjs kütüphane adı npm adından farklı olanlar.</summary>
    private static readonly Dictionary<string, string> CdnjsToNpm = new(StringComparer.OrdinalIgnoreCase)
    {
        ["twitter-bootstrap"] = "bootstrap",
        ["jquery-validate"] = "jquery-validation",
        ["jqueryui"] = "jquery-ui",
        ["angular.js"] = "angular",
        ["moment.js"] = "moment",
        ["datatables"] = "datatables.net",
        ["lodash.js"] = "lodash",
        ["handlebars.js"] = "handlebars",
    };

    public List<PackageRef> Packages { get; } = new();
    public List<(string Project, string Framework, int Line)> Frameworks { get; } = new();
    public List<ImageRef> Images { get; } = new();

    public void Collect(SourceFiles files)
    {
        var webRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var proj in files.WithExtension(".csproj", ".fsproj", ".vbproj", ".props"))
        {
            CollectNuGetProject(files, proj);
            var dir = Path.GetDirectoryName(proj)!;
            webRoots.Add(Path.Combine(dir, "wwwroot"));
            webRoots.Add(Path.Combine(dir, "Scripts"));
        }

        foreach (var cfg in files.Files.Where(f => Path.GetFileName(f).Equals("packages.config", StringComparison.OrdinalIgnoreCase)))
        {
            ReadPackagesConfig(cfg, files.Relative(cfg));
            webRoots.Add(Path.Combine(Path.GetDirectoryName(cfg)!, "Scripts"));
        }

        foreach (var pkgJson in files.Files.Where(f => Path.GetFileName(f).Equals("package.json", StringComparison.OrdinalIgnoreCase)))
            CollectNpmProject(files, pkgJson);

        foreach (var libman in files.Files.Where(f => Path.GetFileName(f).Equals("libman.json", StringComparison.OrdinalIgnoreCase)))
        {
            ReadLibman(libman, files.Relative(libman));
            webRoots.Add(Path.Combine(Path.GetDirectoryName(libman)!, "wwwroot"));
        }

        CollectClientLibraries(files, webRoots);

        foreach (var df in files.Files.Where(IsDockerfile))
            ReadDockerfile(files.Read(df), files.Relative(df));

        var dedup = Packages
            .GroupBy(p => (p.Ecosystem, Name: p.Name.ToLowerInvariant(), p.Version, p.Project))
            .Select(g => g.OrderByDescending(p => p.Direct).ThenBy(p => p.Approximate).First())
            .ToList();
        Packages.Clear();
        Packages.AddRange(dedup);
    }

    // ───────────────────────────── NuGet ─────────────────────────────

    private void CollectNuGetProject(SourceFiles files, string proj)
    {
        var text = files.Read(proj);
        var rel = files.Relative(proj);
        var declared = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in PackageRefAttr.Matches(text)) declared[m.Groups["name"].Value] = m.Groups["ver"].Value;
        foreach (Match m in PackageRefChild.Matches(text)) declared[m.Groups["name"].Value] = m.Groups["ver"].Value;
        var directNames = new HashSet<string>(declared.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (Match m in PackageRefNoVersion.Matches(text)) directNames.Add(m.Groups["name"].Value);

        foreach (Match m in TargetFramework.Matches(text))
        {
            var line = text.AsSpan(0, m.Index).Count('\n') + 1;
            foreach (var tf in m.Groups["tf"].Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                Frameworks.Add((rel, tf, line));
        }

        // Kesin (restore edilmiş) sürümler: önce commit'lenebilen packages.lock.json, yoksa obj/project.assets.json.
        var dir = Path.GetDirectoryName(proj)!;
        var resolved = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var lockFile = Path.Combine(dir, "packages.lock.json");
        var assets = Path.Combine(dir, "obj", "project.assets.json");
        if (!proj.EndsWith(".props", StringComparison.OrdinalIgnoreCase))
        {
            if (File.Exists(lockFile)) ReadNuGetLock(lockFile, resolved, directNames);
            else if (File.Exists(assets)) ReadAssets(assets, resolved, directNames);
        }

        foreach (var name in directNames)
        {
            if (resolved.TryGetValue(name, out var exact))
                Packages.Add(new PackageRef("NuGet", name, exact, true, rel));
            else if (declared.TryGetValue(name, out var raw) && NuGetVersion(raw) is { } v)
                Packages.Add(new PackageRef("NuGet", name, v.Version, true, rel, v.Approximate));
        }
        foreach (var (name, ver) in resolved)
            if (!directNames.Contains(name)) Packages.Add(new PackageRef("NuGet", name, ver, false, rel));
    }

    /// <summary>NuGet sürüm ifadesini çözer: "1.2.3" kesin, "[1.2.3]" kesin, "[1.0,2.0)" / "8.*" / "1.0" (minimum) yaklaşık.</summary>
    internal static (string Version, bool Approximate)? NuGetVersion(string raw)
    {
        raw = raw.Trim();
        if (raw.Length == 0 || raw.Contains("$(")) return null;
        var approximate = false;
        if (raw[0] is '[' or '(')
        {
            var inner = raw.Trim('[', '(', ']', ')');
            approximate = !(raw[0] == '[' && raw[^1] == ']' && !inner.Contains(','));
            raw = inner.Split(',')[0].Trim();
            if (raw.Length == 0) return null;
        }
        if (raw.Contains('*'))
        {
            approximate = true;
            var dash = raw.IndexOf('-');
            if (dash >= 0) raw = raw[..dash];
            raw = string.Join('.', raw.Split('.').Select(p => p == "*" ? "0" : p));
            if (!char.IsDigit(raw[0])) return null;
        }
        return (raw, approximate);
    }

    private static void ReadNuGetLock(string path, Dictionary<string, string> resolved, HashSet<string> directNames)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (!doc.RootElement.TryGetProperty("dependencies", out var tfms)) return;
            foreach (var tfm in tfms.EnumerateObject())
            foreach (var dep in tfm.Value.EnumerateObject())
            {
                var type = dep.Value.TryGetProperty("type", out var t) ? t.GetString() : null;
                if (type == "Project" || !dep.Value.TryGetProperty("resolved", out var r) || r.GetString() is not { Length: > 0 } ver) continue;
                if (type == "Direct") directNames.Add(dep.Name);
                resolved.TryAdd(dep.Name, ver);
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"packages.lock.json okunamadı: {path}: {ex.Message}");
        }
    }

    private static void ReadAssets(string path, Dictionary<string, string> resolved, HashSet<string> directNames)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (doc.RootElement.TryGetProperty("project", out var project) && project.TryGetProperty("frameworks", out var fws))
                foreach (var fw in fws.EnumerateObject())
                    if (fw.Value.TryGetProperty("dependencies", out var deps))
                        foreach (var d in deps.EnumerateObject()) directNames.Add(d.Name);

            if (!doc.RootElement.TryGetProperty("libraries", out var libs)) return;
            foreach (var lib in libs.EnumerateObject())
            {
                if (!lib.Value.TryGetProperty("type", out var type) || type.GetString() != "package") continue;
                var parts = lib.Name.Split('/');
                if (parts.Length == 2) resolved.TryAdd(parts[0], parts[1]);
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"project.assets.json okunamadı: {path}: {ex.Message}");
        }
    }

    private void ReadPackagesConfig(string path, string rel)
    {
        try
        {
            var doc = XDocument.Load(path);
            foreach (var p in doc.Descendants("package"))
            {
                var id = (string?)p.Attribute("id");
                var ver = (string?)p.Attribute("version");
                if (string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(ver)) continue;
                // packages.config düz listedir; geçişli bağımlılıklar da burada yer alır.
                Packages.Add(new PackageRef("NuGet", id, ver.Trim(), true, rel));
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"packages.config okunamadı: {path}: {ex.Message}");
        }
    }

    // ───────────────────────────── npm ─────────────────────────────

    private void CollectNpmProject(SourceFiles files, string pkgJson)
    {
        var dir = Path.GetDirectoryName(pkgJson)!;
        var directNames = ReadDirectNames(pkgJson);

        foreach (var lockName in new[] { "package-lock.json", "npm-shrinkwrap.json" })
        {
            var lockPath = Path.Combine(dir, lockName);
            if (!File.Exists(lockPath)) continue;
            ReadNpmLock(lockPath, files.Relative(lockPath), directNames);
            return;
        }
        var yarn = Path.Combine(dir, "yarn.lock");
        if (File.Exists(yarn))
        {
            ReadYarnLock(yarn, files.Relative(yarn), directNames);
            return;
        }
        var pnpm = Path.Combine(dir, "pnpm-lock.yaml");
        if (File.Exists(pnpm))
        {
            ReadPnpmLock(pnpm, files.Relative(pnpm), directNames);
            return;
        }
        ReadPackageJson(pkgJson, files.Relative(pkgJson));
    }

    private static readonly string[] DependencySections = { "dependencies", "devDependencies", "optionalDependencies" };

    private static HashSet<string> ReadDirectNames(string pkgJson)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(pkgJson));
            foreach (var section in DependencySections)
                if (doc.RootElement.TryGetProperty(section, out var deps) && deps.ValueKind == JsonValueKind.Object)
                    foreach (var d in deps.EnumerateObject()) names.Add(d.Name);
        }
        catch (Exception ex)
        {
            Log.Debug($"package.json okunamadı: {pkgJson}: {ex.Message}");
        }
        return names;
    }

    private void AddNpm(string name, string version, string rel, HashSet<string> directNames)
    {
        if (!SemverLike.IsMatch(version)) return;
        Packages.Add(new PackageRef("npm", name, version, directNames.Contains(name), rel));
    }

    private void ReadNpmLock(string path, string rel, HashSet<string> directNames)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (doc.RootElement.TryGetProperty("packages", out var pkgs))
            {
                // lockfileVersion 2/3
                foreach (var p in pkgs.EnumerateObject())
                {
                    var idx = p.Name.LastIndexOf("node_modules/", StringComparison.Ordinal);
                    if (idx < 0) continue; // kök paket veya workspace kaynak klasörü
                    if (p.Value.TryGetProperty("link", out var link) && link.ValueKind == JsonValueKind.True) continue;
                    if (!p.Value.TryGetProperty("version", out var ver)) continue;
                    var installedAs = p.Name[(idx + "node_modules/".Length)..];
                    var name = p.Value.TryGetProperty("name", out var n) && n.GetString() is { Length: > 0 } real ? real : installedAs;
                    var version = ver.GetString() ?? "";
                    // Yalnızca kökteki node_modules/<ad> girdisi doğrudan bağımlılık olabilir.
                    var isDirect = idx == 0 && directNames.Contains(installedAs);
                    if (SemverLike.IsMatch(version)) Packages.Add(new PackageRef("npm", name, version, isDirect, rel));
                }
            }
            else if (doc.RootElement.TryGetProperty("dependencies", out var deps))
            {
                // lockfileVersion 1: iç içe "dependencies" ağacı
                WalkNpmV1(deps, rel, directNames, topLevel: true);
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"{Path.GetFileName(path)} okunamadı: {path}: {ex.Message}");
        }
    }

    private void WalkNpmV1(JsonElement deps, string rel, HashSet<string> directNames, bool topLevel)
    {
        foreach (var d in deps.EnumerateObject())
        {
            if (d.Value.TryGetProperty("version", out var verEl) && verEl.GetString() is { } ver)
            {
                var name = d.Name;
                if (ver.StartsWith("npm:", StringComparison.Ordinal) && ver.LastIndexOf('@') is var at and > 5)
                {
                    name = ver[4..at];
                    ver = ver[(at + 1)..];
                }
                var isDirect = topLevel && directNames.Contains(d.Name);
                if (SemverLike.IsMatch(ver)) Packages.Add(new PackageRef("npm", name, ver, isDirect, rel));
            }
            if (d.Value.TryGetProperty("dependencies", out var nested) && nested.ValueKind == JsonValueKind.Object)
                WalkNpmV1(nested, rel, directNames, topLevel: false);
        }
    }

    private static readonly string[] YarnSkipProtocols = { "@workspace:", "@link:", "@portal:", "@file:", "@exec:", "@git", "@http", "@github:" };

    /// <summary>yarn.lock v1 ("version \"1.2.3\"") ve berry/v2+ ("version: 1.2.3") biçimleri.</summary>
    private void ReadYarnLock(string path, string rel, HashSet<string> directNames)
    {
        try
        {
            string? name = null;
            foreach (var line in File.ReadLines(path))
            {
                if (line.Length == 0 || line[0] == '#') continue;
                if (!char.IsWhiteSpace(line[0]))
                {
                    name = null;
                    if (!line.EndsWith(':') || line.StartsWith("__metadata", StringComparison.Ordinal)) continue;
                    var spec = line.TrimEnd(':').Split(',')[0].Trim().Trim('"');
                    if (YarnSkipProtocols.Any(p => spec.Contains(p, StringComparison.Ordinal))) continue;
                    var at = spec.IndexOf('@', 1);
                    if (at <= 0) continue;
                    name = spec[..at];
                    var range = spec[(at + 1)..];
                    // Takma ad: "alias@npm:gercek-paket@^1.0.0"
                    if (range.StartsWith("npm:", StringComparison.Ordinal) && range.LastIndexOf('@') is var at2 and > 5)
                        name = range[4..at2];
                    continue;
                }
                if (name is null) continue;
                var trimmed = line.Trim();
                if (!trimmed.StartsWith("version", StringComparison.Ordinal)) continue;
                var ver = trimmed["version".Length..].TrimStart(':', ' ').Trim('"');
                AddNpm(name, ver, rel, directNames);
                name = null;
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"yarn.lock okunamadı: {path}: {ex.Message}");
        }
    }

    /// <summary>pnpm-lock.yaml; lockfileVersion 5.x ("/ad/1.2.3_peer"), 6.x ("/ad@1.2.3(peer)") ve 9.x ("ad@1.2.3").</summary>
    private void ReadPnpmLock(string path, string rel, HashSet<string> directNames)
    {
        try
        {
            var yaml = new YamlStream();
            using (var reader = new StreamReader(path)) yaml.Load(reader);
            if (yaml.Documents.Count == 0 || yaml.Documents[0].RootNode is not YamlMappingNode root) return;
            var lockVersion = root.Children.TryGetValue(new YamlScalarNode("lockfileVersion"), out var lv) ? (lv as YamlScalarNode)?.Value ?? "" : "";
            var slashStyle = lockVersion.StartsWith('5');
            if (!root.Children.TryGetValue(new YamlScalarNode("packages"), out var pkgsNode) || pkgsNode is not YamlMappingNode pkgs) return;

            foreach (var key in pkgs.Children.Keys.OfType<YamlScalarNode>().Select(k => k.Value ?? ""))
            {
                var k = key.TrimStart('/');
                var paren = k.IndexOf('(');
                if (paren > 0) k = k[..paren];
                string pkgName, ver;
                if (slashStyle)
                {
                    var slash = k.LastIndexOf('/');
                    if (slash <= 0) continue;
                    pkgName = k[..slash];
                    ver = k[(slash + 1)..];
                    var underscore = ver.IndexOf('_');
                    if (underscore > 0) ver = ver[..underscore];
                }
                else
                {
                    var at = k.LastIndexOf('@');
                    if (at <= 0) continue;
                    pkgName = k[..at];
                    ver = k[(at + 1)..];
                }
                AddNpm(pkgName, ver, rel, directNames);
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"pnpm-lock.yaml okunamadı: {path}: {ex.Message}");
        }
    }

    /// <summary>Lock dosyası yoksa: package.json aralıklarının alt sınırı (yaklaşık).</summary>
    private void ReadPackageJson(string path, string rel)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            foreach (var section in DependencySections)
            {
                if (!doc.RootElement.TryGetProperty(section, out var deps) || deps.ValueKind != JsonValueKind.Object) continue;
                foreach (var d in deps.EnumerateObject())
                {
                    if (NpmRangeLowerBound(d.Value.GetString() ?? "") is not { } v) continue;
                    var name = d.Name;
                    var range = d.Value.GetString()!.Trim();
                    if (range.StartsWith("npm:", StringComparison.Ordinal) && range.LastIndexOf('@') is var at and > 5)
                        name = range[4..at];
                    Packages.Add(new PackageRef("npm", name, v.Version, true, rel, v.Approximate));
                }
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"package.json okunamadı: {path}: {ex.Message}");
        }
    }

    /// <summary>"1.2.3" kesin; "^1.2", "~1.2.3", ">=1.0 <2", "1.x" yaklaşık (alt sınır); git/file/workspace/latest/* yok sayılır.</summary>
    internal static (string Version, bool Approximate)? NpmRangeLowerBound(string spec)
    {
        spec = spec.Trim();
        if (spec.StartsWith("npm:", StringComparison.Ordinal))
        {
            var at = spec.LastIndexOf('@');
            if (at <= 5) return null;
            spec = spec[(at + 1)..];
        }
        if (spec.Length == 0 || spec.Contains(':') || spec.Contains('/') || spec is "*" or "latest" or "x" or "next") return null;
        var first = spec.Split("||")[0].Trim();
        if (first.StartsWith('<')) return null; // yalnızca üst sınır
        var m = Regex.Match(first, @"(?<n>\d+(?:\.(?:\d+|[xX*])){0,2})(?<pre>-[0-9A-Za-z\.\-]+)?");
        if (!m.Success) return null;
        var parts = m.Groups["n"].Value.Split('.').Select(p => p is "x" or "X" or "*" ? "0" : p).ToList();
        while (parts.Count < 3) parts.Add("0");
        var version = string.Join('.', parts) + m.Groups["pre"].Value;
        var exact = Regex.IsMatch(first, @"^=?v?\d+\.\d+\.\d+(-[0-9A-Za-z\.\-]+)?$");
        return (version, !exact);
    }

    // ───────────────────────────── İstemci tarafı kütüphaneler ─────────────────────────────

    private void ReadLibman(string path, string rel)
    {
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            var defaultProvider = doc.RootElement.TryGetProperty("defaultProvider", out var dp) ? dp.GetString() : null;
            if (!doc.RootElement.TryGetProperty("libraries", out var libs)) return;
            foreach (var lib in libs.EnumerateArray())
            {
                var spec = lib.TryGetProperty("library", out var l) ? l.GetString() : null;
                var provider = lib.TryGetProperty("provider", out var p) ? p.GetString() : defaultProvider;
                if (string.IsNullOrEmpty(spec) || provider is "filesystem") continue;
                var at = spec.LastIndexOf('@');
                if (at <= 0) continue;
                var name = spec[..at];
                var ver = spec[(at + 1)..];
                if (provider is "cdnjs" && CdnjsToNpm.TryGetValue(name, out var npm)) name = npm;
                if (SemverLike.IsMatch(ver)) Packages.Add(new PackageRef("npm", name, ver, true, rel));
            }
        }
        catch (Exception ex)
        {
            Log.Debug($"libman.json okunamadı: {path}: {ex.Message}");
        }
    }

    /// <summary>wwwroot/ ve Scripts/ altındaki kopyalanmış JS kütüphanelerini dosya başlığındaki sürüm bilgisinden tanır.</summary>
    private void CollectClientLibraries(SourceFiles files, IEnumerable<string> roots)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var scanned = 0;
        foreach (var root in roots.Where(Directory.Exists))
        {
            IEnumerable<string> jsFiles;
            try
            {
                jsFiles = Directory.EnumerateFiles(root, "*.js", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true })
                    .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}node_modules{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase));
            }
            catch (Exception) { continue; }

            foreach (var js in jsFiles)
            {
                if (!seen.Add(js) || ++scanned > 5000) continue;
                try
                {
                    var info = new FileInfo(js);
                    if (info.Length < 200 || info.Length > 5_000_000) continue;
                    string head;
                    using (var reader = new StreamReader(js))
                    {
                        var buf = new char[4096];
                        head = new string(buf, 0, reader.ReadBlock(buf, 0, buf.Length));
                    }
                    var rel = files.Relative(js);
                    foreach (var (npm, sig) in ClientLibSignatures)
                    {
                        var m = sig.Match(head);
                        if (!m.Success) continue;
                        Packages.Add(new PackageRef("npm", npm, m.Groups["v"].Value, true, rel));
                        break;
                    }
                    if (head.Contains("Lodash", StringComparison.Ordinal) && LodashVersion.Match(File.ReadAllText(js)) is { Success: true } lm)
                        Packages.Add(new PackageRef("npm", "lodash", lm.Groups["v"].Value, true, rel));
                }
                catch (Exception ex)
                {
                    Log.Debug($"JS kütüphanesi okunamadı: {js}: {ex.Message}");
                }
            }
        }
    }

    // ───────────────────────────── Dockerfile ─────────────────────────────

    private static bool IsDockerfile(string path)
    {
        var name = Path.GetFileName(path);
        return name.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase)
               || name.StartsWith("Dockerfile.", StringComparison.OrdinalIgnoreCase)
               || name.EndsWith(".dockerfile", StringComparison.OrdinalIgnoreCase);
    }

    internal void ReadDockerfile(string text, string rel)
    {
        var stages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in FromLine.Matches(text))
        {
            var image = m.Groups["img"].Value;
            var line = text.AsSpan(0, m.Index).Count('\n') + 1;
            // Önceki aşamaya referans, scratch veya ARG ile parametrik imaj: sürüm statik olarak bilinemez.
            var skip = image.Contains('$') || image.Equals("scratch", StringComparison.OrdinalIgnoreCase) || stages.Contains(image);
            if (m.Groups["alias"].Success) stages.Add(m.Groups["alias"].Value);
            if (!skip) Images.Add(new ImageRef(rel, image.ToLowerInvariant(), line));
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
