using SecScan.Core;
using SecScan.Reporting;

namespace SecScan.Triage;

public sealed class AppSection
{
    public required ProjectInfo App { get; init; }
    public List<FindingGroup> Groups { get; init; } = new();
    public List<LibrarySection> OwnLibraries { get; init; } = new();
}

public sealed class LibrarySection
{
    public required ProjectInfo Library { get; init; }
    public List<string> UsingApplications { get; init; } = new();
    public List<FindingGroup> Groups { get; init; } = new();
}

public sealed class ProjectSection
{
    public required ProjectInfo Project { get; init; }
    public List<FindingGroup> Groups { get; init; } = new();
}

/// <summary>Paket kartı: bir paket × proje grubu ve türetilmiş alanları.</summary>
public sealed class PackageGroup
{
    public required FindingGroup Group { get; init; }
    /// <summary>Gruptaki kurulu sürümler (VersionComparer ile artan).</summary>
    public List<string> Versions { get; init; } = new();
    /// <summary>Advisory'lerin düzeltme sürümlerinin en büyüğü; biri bilinmiyorsa null (RecommendedUnknown).</summary>
    public string? RecommendedVersion { get; init; }
    public bool RecommendedUnknown { get; init; }
    public string Scope { get; init; } = "unknown";
    public bool Direct { get; init; }
}

/// <summary>Paket (SCA) bölümü: ana kartlar ve dolaylı/geliştirme paketlerinin ikincil listesi.</summary>
public sealed class PackageSection
{
    public List<PackageGroup> Main { get; init; } = new();
    public List<PackageGroup> Secondary { get; init; } = new();
}

public sealed class AppSummary
{
    public required string App { get; init; }
    /// <summary>Uygulamanın kendi bölümündeki (kendi kütüphaneleri dahil) grupların önem dağılımı.</summary>
    public SortedDictionary<Severity, int> Own { get; init; } = new();
    /// <summary>Uygulamayı da kullanan paylaşılan kütüphane gruplarının önem dağılımı.</summary>
    public SortedDictionary<Severity, int> Shared { get; init; } = new();
}

public sealed class ReportModel
{
    public required ScanResult Result { get; init; }
    public List<AppSection> Applications { get; init; } = new();
    public List<LibrarySection> SharedLibraries { get; init; } = new();
    public List<ProjectSection> TestProjects { get; init; } = new();
    public PackageSection Packages { get; init; } = new();
    public List<FindingGroup> Top10 { get; init; } = new();
    public List<AppSummary> Summary { get; init; } = new();
    public int NotInProjectFindings { get; init; }
    public List<string> Warnings { get; init; } = new();
    /// <summary>Tüm gruplar (bölümden bağımsız), gruplama sırasıyla; JSON <c>Groups</c> alanı için.</summary>
    public List<FindingGroup> Groups { get; init; } = new();
    /// <summary>Ham sonuçtaki projeler ve gruplar için sentezlenen kök/bilinmeyen projeler; JSON <c>Projects</c> alanı için.</summary>
    public List<ProjectInfo> Projects { get; init; } = new();

    internal const string ScaCategory = "SCA";

    internal static ReportModel Create(ScanResult result, IReadOnlyList<ProjectInfo> projects, List<FindingGroup> groups)
    {
        var byId = new Dictionary<string, ProjectInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in projects) byId.TryAdd(p.Id, p);

        var apps = new Dictionary<string, AppSection>(StringComparer.OrdinalIgnoreCase);
        AppSection AppFor(ProjectInfo p) => apps.TryGetValue(p.Id, out var a) ? a : apps[p.Id] = new AppSection { App = p };
        foreach (var p in projects.Where(p => p.Role == ProjectRole.Application)) AppFor(p);

        var shared = new Dictionary<string, LibrarySection>(StringComparer.OrdinalIgnoreCase);
        var own = new Dictionary<string, Dictionary<string, LibrarySection>>(StringComparer.OrdinalIgnoreCase);
        var tests = new Dictionary<string, ProjectSection>(StringComparer.OrdinalIgnoreCase);
        var packages = PackageGrouping.Place(groups.Where(g => g.Category == ScaCategory).ToList());
        var secondaryIds = packages.Secondary.Select(p => p.Group.GroupId).ToHashSet(StringComparer.Ordinal);

        foreach (var g in groups)
        {
            if (g.Category == ScaCategory) continue;

            if (g.Project == ProjectIndex.RootId || !byId.TryGetValue(g.Project, out var p))
            {
                var info = byId.GetValueOrDefault(g.Project) ?? new ProjectInfo
                {
                    Id = g.Project, Name = g.Project, Dir = g.Project == ProjectIndex.RootId ? "" : g.Project,
                    Kind = ProjectKind.Root, Role = ProjectRole.Application
                };
                AppFor(info).Groups.Add(g);
            }
            else if (p.Role == ProjectRole.Test)
            {
                if (!tests.TryGetValue(p.Id, out var t)) tests[p.Id] = t = new ProjectSection { Project = p };
                t.Groups.Add(g);
            }
            else if (p.Role == ProjectRole.Application)
                AppFor(p).Groups.Add(g);
            else
            {
                var users = p.UsingApplications.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                if (users.Count == 1 && apps.ContainsKey(users[0]))
                {
                    if (!own.TryGetValue(users[0], out var libs)) own[users[0]] = libs = new(StringComparer.OrdinalIgnoreCase);
                    if (!libs.TryGetValue(p.Id, out var l)) libs[p.Id] = l = new LibrarySection { Library = p, UsingApplications = users };
                    l.Groups.Add(g);
                }
                else
                {
                    if (!shared.TryGetValue(p.Id, out var l))
                        shared[p.Id] = l = new LibrarySection { Library = p, UsingApplications = users.OrderBy(u => u, StringComparer.Ordinal).ToList() };
                    l.Groups.Add(g);
                }
            }
        }

        foreach (var (appId, libs) in own)
            apps[appId].OwnLibraries.AddRange(libs.Values.OrderBy(l => l.Library.Name, StringComparer.Ordinal));

        var appList = apps.Values
            .OrderBy(a => a.App.Id == ProjectIndex.RootId ? 1 : 0)
            .ThenBy(a => a.App.Name, StringComparer.Ordinal).ThenBy(a => a.App.Id, StringComparer.Ordinal).ToList();
        var sharedList = shared.Values.OrderBy(l => l.Library.Name, StringComparer.Ordinal).ThenBy(l => l.Library.Id, StringComparer.Ordinal).ToList();

        var summary = appList.Select(a =>
        {
            var s = new AppSummary { App = a.App.Name };
            foreach (var g in a.Groups.Concat(a.OwnLibraries.SelectMany(l => l.Groups))) s.Own[g.Severity] = s.Own.GetValueOrDefault(g.Severity) + 1;
            foreach (var l in sharedList.Where(l => l.UsingApplications.Contains(a.App.Id, StringComparer.OrdinalIgnoreCase)))
                foreach (var g in l.Groups) s.Shared[g.Severity] = s.Shared.GetValueOrDefault(g.Severity) + 1;
            return s;
        }).ToList();

        return new ReportModel
        {
            Result = result,
            Applications = appList,
            SharedLibraries = sharedList,
            TestProjects = tests.Values.OrderBy(t => t.Project.Name, StringComparer.Ordinal).ThenBy(t => t.Project.Id, StringComparer.Ordinal).ToList(),
            Packages = packages,
            Top10 = groups.Where(g => !secondaryIds.Contains(g.GroupId)).Take(10).ToList(),
            Summary = summary,
            NotInProjectFindings = result.Findings.Count(f => f.NotInProject),
            Warnings = result.Warnings,
            Groups = groups,
            Projects = projects.Concat(appList.Select(a => a.App).Where(a => !byId.ContainsKey(a.Id))).ToList()
        };
    }
}
