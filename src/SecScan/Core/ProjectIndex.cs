using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Analyzers.CSharp;

namespace SecScan.Core;

public enum ProjectKind { Csproj, WebConfig, PackageJson, Root }

public enum ProjectRole { Application, Library, Test }

public sealed class ProjectInfo
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Dir { get; init; }
    public required ProjectKind Kind { get; init; }
    public bool SdkStyle { get; set; }
    /// <summary>Çözülmüş ProjectReference kimlikleri.</summary>
    public List<string> References { get; set; } = new();
    public ProjectRole Role { get; set; } = ProjectRole.Library;
    /// <summary>Kapanışı bu projeyi içeren uygulamaların kimlikleri (kendisi uygulamaysa kendisi).</summary>
    public List<string> UsingApplications { get; set; } = new();
    /// <summary>Proje klasörü dışından Compile ile bağlanan .cs dosyaları.</summary>
    public List<string> LinkedFiles { get; set; } = new();
    public int NotInProjectFiles { get; set; }
    internal bool IsTestProject { get; set; }
    internal bool HasEntryPoint { get; set; }
}

/// <summary>Dosyadan projeye eşleme: en yakın .csproj; yoksa en yakın Web.config / package.json klasörü; yoksa kök (".").</summary>
public sealed class ProjectIndex
{
    public const string RootId = ".";

    private readonly Dictionary<string, ProjectInfo> _csproj = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ProjectInfo> _folder = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ProjectInfo> _projects = new();
    /// <summary>Aynı klasördeki diğer csproj yolları → klasörün projesi. Klasör tek proje sayılır; hepsinin derledikleri ve referansları birleşir.</summary>
    private readonly Dictionary<string, ProjectInfo> _siblings = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<ProjectInfo> Projects => _projects;

    public static ProjectIndex Build(SourceFiles files)
    {
        var idx = new ProjectIndex();
        var ordered = files.Files.Select(files.Relative).OrderBy(r => r, StringComparer.OrdinalIgnoreCase).ToList();
        var csprojDirs = ordered.Where(r => r.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase)).Select(DirOf)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var rel in ordered)
        {
            var name = rel[(rel.LastIndexOf('/') + 1)..];
            var dir = DirOf(rel);
            if (name.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase))
            {
                if (idx._csproj.TryGetValue(dir, out var first)) // aynı klasörde birden çoksa kimlik ada göre ilkinindir
                {
                    idx._siblings[rel] = first;
                    continue;
                }
                var p = new ProjectInfo { Id = rel, Name = name[..^".csproj".Length], Dir = dir, Kind = ProjectKind.Csproj };
                idx._csproj[dir] = p;
                idx._projects.Add(p);
            }
            else if (name.Equals("Web.config", StringComparison.OrdinalIgnoreCase) || name.Equals("package.json", StringComparison.OrdinalIgnoreCase))
            {
                if (idx._folder.ContainsKey(dir)) continue;
                // Klasörü bir csproj zaten kapsıyorsa klasör projesi açılmaz (yalnız yedek model).
                var covered = false;
                for (var d = dir; ; d = DirOf(d))
                {
                    if (csprojDirs.Contains(d)) { covered = true; break; }
                    if (d.Length == 0) break;
                }
                if (covered) continue;
                var kind = name.Equals("package.json", StringComparison.OrdinalIgnoreCase) ? ProjectKind.PackageJson : ProjectKind.WebConfig;
                var p = new ProjectInfo
                {
                    Id = dir.Length == 0 ? RootId : dir,
                    Name = dir.Length == 0 ? "(kök)" : dir[(dir.LastIndexOf('/') + 1)..],
                    Dir = dir,
                    Kind = kind
                };
                idx._folder[dir] = p;
                idx._projects.Add(p);
            }
        }
        idx.Analyze(files);
        return idx;
    }

    private sealed class CompileSpec
    {
        public bool SdkDefaults;
        public HashSet<string> IncludeExact = new(StringComparer.OrdinalIgnoreCase);
        public List<Regex> IncludeGlobs = new();
        public List<string> IncludeGlobSrc = new();
        public HashSet<string> RemoveExact = new(StringComparer.OrdinalIgnoreCase);
        public List<Regex> RemoveGlobs = new();
        public bool HasIncludes => IncludeExact.Count > 0 || IncludeGlobs.Count > 0;
        public bool Includes(string f) => IncludeExact.Contains(f) || IncludeGlobs.Any(r => r.IsMatch(f));
        public bool Removes(string f) => RemoveExact.Contains(f) || RemoveGlobs.Any(r => r.IsMatch(f));
        public static void Add(string resolved, HashSet<string> exact, List<Regex> globs)
        {
            if (resolved.IndexOfAny(new[] { '*', '?' }) < 0) exact.Add(resolved);
            else globs.Add(Glob.ToRegex(resolved, compiled: false));
        }
    }

    private readonly Dictionary<string, List<string>> _linkers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, bool> _inProject = new(StringComparer.OrdinalIgnoreCase);

    private void Analyze(SourceFiles files)
    {
        var rels = files.Files.Select(files.Relative).ToList();
        var csFiles = rels.Where(r => r.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)).ToList();
        var specs = new Dictionary<string, List<CompileSpec>>(StringComparer.OrdinalIgnoreCase);
        var csprojs = _projects.Where(p => p.Kind == ProjectKind.Csproj).Select(p => (Project: p, File: p.Id))
            .Concat(_siblings.OrderBy(s => s.Key, StringComparer.OrdinalIgnoreCase).Select(s => (Project: s.Value, File: s.Key))).ToList();

        foreach (var (p, file) in csprojs)
        {
            var spec = new CompileSpec { SdkDefaults = true };
            if (!specs.TryGetValue(p.Id, out var own)) specs[p.Id] = own = new List<CompileSpec>();
            own.Add(spec);
            XDocument doc;
            try
            {
                doc = XDocument.Parse(files.Read(Path.Combine(files.Root, file)));
            }
            catch (XmlException ex)
            {
                Log.Warn($"{file} okunamadı ({ex.Message.Split('\n')[0]}); klasör projesi gibi ele alınıyor.");
                p.SdkStyle = true;
                continue;
            }
            if (doc.Root is null || doc.Root.Name.LocalName != "Project")
            {
                Log.Warn($"{file} okunamadı (kök öğe Project değil); klasör projesi gibi ele alınıyor.");
                p.SdkStyle = true;
                continue;
            }

            var all = doc.Descendants().ToList();
            bool Is(XElement e, string n) => e.Name.LocalName == n;
            var sdkStyle = doc.Root.Attribute("Sdk") is not null || all.Any(e => Is(e, "Sdk") || (Is(e, "Import") && e.Attribute("Sdk") is not null));
            p.SdkStyle |= sdkStyle;
            var isTest =
                all.Any(e => Is(e, "IsTestProject") && e.Value.Trim().Equals("true", StringComparison.OrdinalIgnoreCase)) ||
                all.Any(e => Is(e, "PackageReference") && string.Equals((string?)e.Attribute("Include"), "Microsoft.NET.Test.Sdk", StringComparison.OrdinalIgnoreCase));
            p.IsTestProject = own.Count == 1 ? isTest : p.IsTestProject && isTest;
            // Koşullu dışlama bazı derlemelerde uygulanmaz; koşul değerlendirilmediğinden dosya derleniyor sayılır (önemi düşürülmez).
            var defaultsOff = all.Any(e => Is(e, "EnableDefaultCompileItems") && !IsConditional(e) && e.Value.Trim().Equals("false", StringComparison.OrdinalIgnoreCase));
            spec.SdkDefaults = sdkStyle && !defaultsOff;

            foreach (var e in all.Where(e => Is(e, "ProjectReference")))
            {
                var inc = (string?)e.Attribute("Include");
                if (string.IsNullOrWhiteSpace(inc)) continue;
                var target = Resolve(p.Dir, inc);
                if (target is null) continue;
                var t = _siblings.GetValueOrDefault(target) ?? _csproj.Values.FirstOrDefault(c => c.Id.Equals(target, StringComparison.OrdinalIgnoreCase));
                if (t is not null && t != p && !p.References.Contains(t.Id))
                    p.References.Add(t.Id);
            }
            foreach (var e in all.Where(e => Is(e, "Compile")))
            {
                var inc = (string?)e.Attribute("Include");
                if (!string.IsNullOrWhiteSpace(inc))
                {
                    foreach (var part in inc.Split(';', StringSplitOptions.RemoveEmptyEntries))
                        if (Resolve(p.Dir, part.Trim()) is { } r) { CompileSpec.Add(r, spec.IncludeExact, spec.IncludeGlobs); if (r.IndexOfAny(new[] { '*', '?' }) >= 0) spec.IncludeGlobSrc.Add(r); }
                }
                var rem = (string?)e.Attribute("Remove");
                if (!string.IsNullOrWhiteSpace(rem) && !IsConditional(e))
                {
                    foreach (var part in rem.Split(';', StringSplitOptions.RemoveEmptyEntries))
                        if (Resolve(p.Dir, part.Trim()) is { } r) CompileSpec.Add(r, spec.RemoveExact, spec.RemoveGlobs);
                }
            }
        }

        // Bağlantılı dosyalar: proje klasörü dışındaki dosyayı Compile ile gösteren projeler.
        var csSet = new HashSet<string>(csFiles, StringComparer.OrdinalIgnoreCase);
        foreach (var p in _projects.Where(p => p.Kind == ProjectKind.Csproj).OrderBy(p => p.Id, StringComparer.OrdinalIgnoreCase))
        {
            var linked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var spec in specs[p.Id])
            {
                foreach (var e in spec.IncludeExact)
                    if (!IsUnder(e, p.Dir) && csSet.Contains(e)) linked.Add(e);
                for (var gi = 0; gi < spec.IncludeGlobs.Count; gi++)
                {
                    if (IsUnder(spec.IncludeGlobSrc[gi], p.Dir)) continue; // yalnız klasör içini eşleyebilir
                    var g = spec.IncludeGlobs[gi];
                    foreach (var f in csFiles)
                        if (!IsUnder(f, p.Dir) && g.IsMatch(f)) linked.Add(f);
                }
            }
            foreach (var f in linked.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            {
                if (!_linkers.TryGetValue(f, out var l)) _linkers[f] = l = new List<string>();
                l.Add(p.Id);
                p.LinkedFiles.Add(csSet.TryGetValue(f, out var canon) ? canon : f);
            }
        }

        // Projede mi: en yakın csproj bu dosyayı derliyor mu, yoksa bağlayan var mı.
        foreach (var f in csFiles)
        {
            var owner = NearestCsproj(f);
            bool inProj;
            if (owner is null) inProj = true; // csproj yok: değerlendirilecek bir şey yok
            else
                inProj = specs[owner.Id].Any(spec => spec.SdkDefaults
                    ? !spec.Removes(f) || spec.Includes(f)
                    : spec.Includes(f));
            _inProject[f] = inProj || _linkers.ContainsKey(f);
            if (owner is not null && !inProj) _containerNot.Add(f);
            if (!_inProject[f] && owner is not null) owner.NotInProjectFiles++;
        }

        var entryOwners = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in rels)
        {
            var n = r[(r.LastIndexOf('/') + 1)..];
            if (n.Equals("Program.cs", StringComparison.OrdinalIgnoreCase) || n.Equals("Startup.cs", StringComparison.OrdinalIgnoreCase)
                || n.Equals("Global.asax", StringComparison.OrdinalIgnoreCase) || n.Equals("Global.asax.cs", StringComparison.OrdinalIgnoreCase))
                entryOwners.Add(OwnerOf(r));
        }
        foreach (var p in _projects) p.HasEntryPoint = entryOwners.Contains(p.Id);
        AssignRoles(new HashSet<string>(StringComparer.OrdinalIgnoreCase));
    }

    /// <summary>Öğe ya da üstündeki bir grup yalnız bazı derlemelerde geçerli mi (Condition, Choose/Otherwise, Target içi).</summary>
    private static bool IsConditional(XElement e) =>
        e.AncestorsAndSelf().Any(a => !string.IsNullOrWhiteSpace((string?)a.Attribute("Condition")) || a.Name.LocalName is "Otherwise" or "Target");

    private readonly HashSet<string> _containerNot = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Include/Remove desenini proje klasörüne göre kök-göreli '/' yoluna çevirir; kök dışına çıkıyorsa null.</summary>
    private static string? Resolve(string dir, string pattern)
    {
        var parts = new List<string>();
        if (dir.Length > 0) parts.AddRange(dir.Split('/'));
        foreach (var seg in pattern.Replace('\\', '/').Split('/'))
        {
            if (seg is "" or ".") continue;
            if (seg == "..")
            {
                if (parts.Count == 0) return null;
                parts.RemoveAt(parts.Count - 1);
            }
            else parts.Add(seg);
        }
        return string.Join('/', parts);
    }

    private static bool IsUnder(string file, string dir) =>
        dir.Length == 0 || file.StartsWith(dir + "/", StringComparison.OrdinalIgnoreCase);

    private ProjectInfo? NearestCsproj(string rel)
    {
        for (var d = DirOf(rel); ; d = DirOf(d))
        {
            if (_csproj.TryGetValue(d, out var p)) return p;
            if (d.Length == 0) return null;
        }
    }

    private void AssignRoles(HashSet<string> controllerProjects)
    {
        // Controller'ları ayrı bir kütüphanede duran ana proje de uygulamadır. Başka bir uygulamaya referans veren
        // araç/işçi projesi sayılmaz: oradaki controller'lar kendi giriş noktası olan projeye aittir.
        bool HostsControllers(ProjectInfo p) => controllerProjects.Contains(p.Id)
            || Closure(p.Id).Any(id => controllerProjects.Contains(id)
                && _projects.FirstOrDefault(x => x.Id.Equals(id, StringComparison.OrdinalIgnoreCase)) is { HasEntryPoint: false, IsTestProject: false });

        foreach (var p in _projects)
        {
            p.Role = p.Kind switch
            {
                ProjectKind.WebConfig or ProjectKind.PackageJson => ProjectRole.Application,
                ProjectKind.Root => ProjectRole.Library,
                _ when p.IsTestProject => ProjectRole.Test,
                _ when p.HasEntryPoint && HostsControllers(p) => ProjectRole.Application,
                _ => ProjectRole.Library
            };
            p.UsingApplications.Clear();
        }
        var apps = _projects.Where(p => p.Role == ProjectRole.Application).ToList();
        foreach (var app in apps)
            foreach (var id in Closure(app.Id))
                if (_projects.FirstOrDefault(x => x.Id == id) is { } member && !member.UsingApplications.Contains(app.Id))
                    member.UsingApplications.Add(app.Id);
        // Klasör projeleri (Web.config / package.json) kendi kapanışlarını yalnız kendileri sayar.
    }

    /// <summary>Rolleri belirler: giriş noktası olan ve controller'ları kendisinde ya da referans verdiği kütüphanede bulunan csproj uygulamadır.</summary>
    public void ClassifyRoles(CSharpProject cs)
    {
        var controllerProjects = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (tree, rel) in cs.Trees)
        {
            if (!tree.GetRoot().DescendantNodes().OfType<ClassDeclarationSyntax>().Any(CSharpProject.IsController)) continue;
            controllerProjects.Add(OwnerOf(rel));
        }
        AssignRoles(controllerProjects);
    }

    /// <summary>Projenin kendisi ve geçişli referansları.</summary>
    public IReadOnlySet<string> Closure(string projectId)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { projectId };
        var stack = new Stack<string>();
        stack.Push(projectId);
        while (stack.Count > 0)
        {
            var cur = stack.Pop();
            var p = _projects.FirstOrDefault(x => x.Id.Equals(cur, StringComparison.OrdinalIgnoreCase));
            if (p is null) continue;
            foreach (var r in p.References)
                if (set.Add(r)) stack.Push(r);
        }
        return set;
    }

    /// <summary>Dosyayı içeren proje (varsa) ve onu bağlayan projeler; en az bir kimlik döner.</summary>
    public IReadOnlyList<string> ProjectsOf(string relativeFile)
    {
        var f = relativeFile.Replace('\\', '/');
        var result = new List<string>();
        var owner = NearestCsproj(f);
        if (owner is not null && !_containerNot.Contains(f)) result.Add(owner.Id);
        if (_linkers.TryGetValue(f, out var l))
            foreach (var id in l.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                if (!result.Contains(id)) result.Add(id);
        if (result.Count == 0) result.Add(OwnerOf(f));
        return result;
    }

    /// <summary>Yalnız .cs için anlamlıdır: bir csproj tarafından derleniyor mu. Diğer dosyalar her zaman true.</summary>
    public bool IsInProject(string relativeFile)
    {
        var f = relativeFile.Replace('\\', '/');
        if (!f.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)) return true;
        return !_inProject.TryGetValue(f, out var v) || v;
    }

    /// <summary>Dosyanın ait olduğu projenin kimliği; dosya yoksa veya sahibi bulunamazsa ".".</summary>
    public string OwnerOf(string? relativeFile)
    {
        if (string.IsNullOrEmpty(relativeFile)) return RootId;
        relativeFile = relativeFile.Replace('\\', '/');
        var dir = DirOf(relativeFile);
        var near = NearestCsproj(relativeFile);
        if (near is not null && !_containerNot.Contains(relativeFile)) return near.Id;
        if (_linkers.TryGetValue(relativeFile, out var linked)) return linked.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).First();
        if (near is not null) return near.Id;
        for (var d = dir; ; d = DirOf(d))
        {
            if (_folder.TryGetValue(d, out var p)) return p.Id;
            if (d.Length == 0) break;
        }
        return RootId;
    }

    private static string DirOf(string rel)
    {
        var i = rel.LastIndexOf('/');
        return i < 0 ? "" : rel[..i];
    }
}
