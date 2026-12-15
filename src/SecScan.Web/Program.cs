using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using SecScan.Core;
using SecScan.Web.Repos;
using SecScan.Reporting;
using SecScan.Rules;

const string Url = "http://127.0.0.1:5199";

var builder = WebApplication.CreateBuilder(args);
// Yalnızca bu bilgisayardan erişilebilir: arayüz yerel dosya sistemine ve kaynak koda erişir.
builder.WebHost.UseUrls(Url);
builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
    o.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
});
// Repository tokens are encrypted with Data Protection (keys protected by DPAPI for the current Windows user).
builder.Services.AddDataProtection().SetApplicationName("SecScan");
builder.Services.AddSingleton(sp => new ConnectionStore(sp.GetRequiredService<IDataProtectionProvider>(), ConnectionStore.DefaultFile));

var app = builder.Build();
var reportsRoot = ReportsRoot();
var jobs = new ConcurrentDictionary<string, ScanJob>();
GitCloner.CleanupStale();

// Reject requests whose Host is not this machine (DNS rebinding): the UI can read source code and stored tokens.
app.Use(async (ctx, next) =>
{
    if (ctx.Request.Host.Host is not ("127.0.0.1" or "localhost"))
    {
        ctx.Response.StatusCode = StatusCodes.Status400BadRequest;
        return;
    }
    await next();
});

app.UseDefaultFiles();
app.UseStaticFiles();

// ---------------------------------------------------------------- Tarama
app.MapPost("/api/scan", async (ScanRequest req, ConnectionStore store) =>
{
    if (jobs.Values.Any(j => j.Status == "running"))
        return Results.BadRequest(new { error = "Devam eden bir tarama var. Bitmesini bekleyin veya iptal edin." });

    var fromRepo = string.Equals(req.SourceType, "repo", StringComparison.OrdinalIgnoreCase);
    var o = new ScanOptions
    {
        SourcePath = fromRepo || string.IsNullOrWhiteSpace(req.Source) ? null : req.Source.Trim().Trim('"'),
        Sast = req.Sast, Sca = req.Sca, Config = req.Config, Dast = req.Dast,
        Target = string.IsNullOrWhiteSpace(req.Target) ? null : req.Target.Trim(),
        OpenApi = string.IsNullOrWhiteSpace(req.OpenApi) ? null : req.OpenApi.Trim(),
        Token = string.IsNullOrWhiteSpace(req.Token) ? null : req.Token.Trim(),
        DastActive = req.Active, DastUnsafe = req.Unsafe, DastInsecureTls = req.Insecure,
        DastDelayMs = req.DelayMs ?? 50,
        Offline = req.Offline,
        MinSeverity = SeverityParser.Parse(req.MinSeverity, Severity.Info)
    };
    foreach (var e in (req.Excludes ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        o.Excludes.Add(e);

    if (!o.Sast && !o.Sca && !o.Config && !o.Dast)
        return Results.BadRequest(new { error = "En az bir tarama türü seçin." });

    RepoClient? client = null;
    RepoInfo? repo = null;
    string? branch = null;
    if (fromRepo)
    {
        if (!o.Sast && !o.Sca && !o.Config)
            return Results.BadRequest(new { error = "Repository taraması için SAST, SCA veya Konfigürasyon'dan en az birini seçin." });
        var conn = store.Get(req.ConnectionId ?? "");
        if (conn is null) return Results.BadRequest(new { error = "Bir bağlantı seçin (Bağlantılar sekmesinden ekleyebilirsiniz)." });
        if (string.IsNullOrWhiteSpace(req.Repo)) return Results.BadRequest(new { error = "Taranacak repository'yi seçin." });
        try
        {
            client = new RepoClient(conn, store.Token(conn));
            repo = await client.GetRepoAsync(req.Repo.Trim());
        }
        catch (RepoApiException ex) { return Results.BadRequest(new { error = ex.Message }); }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return Results.BadRequest(new { error = "Kayıtlı token çözülemedi; bağlantıyı düzenleyip token'ı yeniden girin." });
        }
        branch = string.IsNullOrWhiteSpace(req.Branch) ? repo.DefaultBranch : req.Branch.Trim();
        if (branch is not null && !GitCloner.IsValidBranch(branch)) return Results.BadRequest(new { error = "Geçersiz branch adı." });
        o.SourcePath = Path.Combine(GitCloner.TempRoot, Guid.NewGuid().ToString("N")[..12]);
        o.SourceLabel = $"{repo.WebUrl ?? repo.CloneUrl} @ {branch ?? "varsayılan branch"}";
    }
    else if ((o.Sast || o.Sca || o.Config) && (o.SourcePath is null || !(Directory.Exists(o.SourcePath) || File.Exists(o.SourcePath))))
        return Results.BadRequest(new { error = "Kaynak klasör bulunamadı." });
    if (o.Dast && (o.Target is null || !Uri.TryCreate(o.Target, UriKind.Absolute, out _)))
        return Results.BadRequest(new { error = "DAST için geçerli bir hedef adres (http/https) girin." });

    var baseName = repo is not null ? repo.FullName.Replace('/', '-') + (branch is null ? "" : "-" + branch)
        : o.SourcePath is null ? new Uri(o.Target!).Host : Path.GetFileName(Path.GetFullPath(o.SourcePath).TrimEnd('\\', '/'));
    var name = Sanitize(baseName) + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss");
    o.OutputDir = Path.Combine(reportsRoot, name);

    var job = new ScanJob { Id = Guid.NewGuid().ToString("N"), Source = o.SourceLabel ?? o.SourcePath ?? o.Target!, ReportName = name };
    jobs[job.Id] = job;

    _ = Task.Run(async () =>
    {
        Log.Sink = job.Add;
        try
        {
            if (repo is not null)
            {
                job.Add($"Repository klonlanıyor: {repo.FullName} ({branch ?? "varsayılan branch"})…");
                Directory.CreateDirectory(GitCloner.TempRoot);
                await GitCloner.CloneAsync(repo.CloneUrl, branch, client!.GitCredential, o.SourcePath!, job.Add, job.Cts.Token);
            }
            var raw = await ScanRunner.ScanAsync(o, job.Cts.Token);
            var model = SecScan.Triage.Triage.Build(raw, new SecScan.Triage.TriageOptions { MinSeverity = o.MinSeverity });
            var result = model.Result;
            RawStore.Write(raw, o.OutputDir);
            Reporter.Write(model, o.OutputDir, new[] { "html", "md", "json" });
            job.Summary = Enum.GetValues<Severity>().ToDictionary(s => s.ToString(), s => result.Count(s));
            job.Add($"Tamamlandı: {result.Findings.Count} bulgu, {result.Duration.TotalSeconds:0.0} sn.");
            job.Status = "done";
        }
        catch (OperationCanceledException)
        {
            job.Add("Tarama iptal edildi.");
            job.Status = "cancelled";
        }
        catch (Exception ex)
        {
            job.Add("HATA: " + ex.GetBaseException().Message);
            job.Status = "failed";
        }
        finally
        {
            if (repo is not null) GitCloner.TryDelete(o.SourcePath!);
        }
    });

    return Results.Ok(new { id = job.Id });
});

app.MapGet("/api/scan/{id}", (string id, int? from) =>
{
    if (!jobs.TryGetValue(id, out var job)) return Results.NotFound();
    var start = Math.Max(0, from ?? 0);
    return Results.Ok(new
    {
        job.Status, job.ReportName, job.Summary, job.Source,
        Logs = job.LogsFrom(start), Next = job.LogCount
    });
});

app.MapPost("/api/scan/{id}/cancel", (string id) =>
{
    if (!jobs.TryGetValue(id, out var job)) return Results.NotFound();
    job.Cts.Cancel();
    return Results.Ok();
});

// ---------------------------------------------------------------- Repository bağlantıları
app.MapGet("/api/connections", (ConnectionStore store) => Results.Ok(store.All().Select(ConnectionDto)));

app.MapPost("/api/connections", async (ConnectionRequest req, ConnectionStore store, CancellationToken ct) =>
{
    var existing = string.IsNullOrWhiteSpace(req.Id) ? null : store.Get(req.Id);
    if (!string.IsNullOrWhiteSpace(req.Id) && existing is null) return Results.NotFound();

    var c = new RepoConnection
    {
        Id = existing?.Id ?? Guid.NewGuid().ToString("N"),
        CreatedAt = existing?.CreatedAt ?? DateTime.Now,
        Provider = req.Provider,
        Name = (req.Name ?? "").Trim(),
        BaseUrl = string.IsNullOrWhiteSpace(req.BaseUrl) ? null : req.BaseUrl.Trim().TrimEnd('/'),
        Username = string.IsNullOrWhiteSpace(req.Username) ? null : req.Username.Trim(),
        Workspace = string.IsNullOrWhiteSpace(req.Workspace) ? null : req.Workspace.Trim(),
    };
    if (RepoClient.Validate(c) is { } invalid) return Results.BadRequest(new { error = invalid });

    string token;
    if (!string.IsNullOrWhiteSpace(req.Token)) token = req.Token.Trim();
    else if (existing is not null && existing.Provider == c.Provider && string.Equals(existing.BaseUrl, c.BaseUrl, StringComparison.OrdinalIgnoreCase))
    {
        try { token = store.Token(existing); }
        catch (System.Security.Cryptography.CryptographicException) { return Results.BadRequest(new { error = "Kayıtlı token çözülemedi; token'ı yeniden girin." }); }
    }
    else return Results.BadRequest(new { error = existing is null ? "Erişim token'ı girin." : "Sunucu adresi değiştiği için token'ı yeniden girin." });

    // Only save connections that actually work.
    string message;
    try { message = await new RepoClient(c, token).TestAsync(ct); }
    catch (RepoApiException ex) { return Results.BadRequest(new { error = ex.Message }); }

    store.SetToken(c, token);
    store.Save(c);
    return Results.Ok(new { connection = ConnectionDto(c), message });
});

app.MapPost("/api/connections/{id}/test", async (string id, ConnectionStore store, CancellationToken ct) =>
{
    var c = store.Get(id);
    if (c is null) return Results.NotFound();
    try { return Results.Ok(new { message = await new RepoClient(c, store.Token(c)).TestAsync(ct) }); }
    catch (RepoApiException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (System.Security.Cryptography.CryptographicException) { return Results.BadRequest(new { error = "Kayıtlı token çözülemedi; token'ı yeniden girin." }); }
});

app.MapDelete("/api/connections/{id}", (string id, ConnectionStore store) =>
{
    store.Delete(id);
    return Results.Ok();
});

app.MapGet("/api/connections/{id}/repos", async (string id, string? q, ConnectionStore store, CancellationToken ct) =>
{
    var c = store.Get(id);
    if (c is null) return Results.NotFound();
    try { return Results.Ok(await new RepoClient(c, store.Token(c)).ListReposAsync(q, ct)); }
    catch (RepoApiException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (System.Security.Cryptography.CryptographicException) { return Results.BadRequest(new { error = "Kayıtlı token çözülemedi; token'ı yeniden girin." }); }
});

app.MapGet("/api/connections/{id}/branches", async (string id, string repo, ConnectionStore store, CancellationToken ct) =>
{
    var c = store.Get(id);
    if (c is null) return Results.NotFound();
    try { return Results.Ok(await new RepoClient(c, store.Token(c)).ListBranchesAsync(repo, ct)); }
    catch (RepoApiException ex) { return Results.BadRequest(new { error = ex.Message }); }
    catch (System.Security.Cryptography.CryptographicException) { return Results.BadRequest(new { error = "Kayıtlı token çözülemedi; token'ı yeniden girin." }); }
});

// ---------------------------------------------------------------- Raporlar
app.MapGet("/api/reports", () =>
{
    if (!Directory.Exists(reportsRoot)) return Results.Ok(Array.Empty<object>());
    var list = Directory.GetDirectories(reportsRoot)
        .Select(d => new DirectoryInfo(d))
        .Where(d => File.Exists(Path.Combine(d.FullName, "secscan-report.json")))
        .OrderByDescending(d => d.LastWriteTime)
        .Select(d =>
        {
            Dictionary<string, int>? summary = null;
            string? source = null, target = null;
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(d.FullName, "secscan-report.json")));
                source = doc.RootElement.GetProperty("Source").GetString();
                target = doc.RootElement.TryGetProperty("Target", out var t) ? t.GetString() : null;
                summary = doc.RootElement.GetProperty("Summary").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetInt32());
            }
            catch (Exception) { }
            return new { name = d.Name, date = d.LastWriteTime, source, target, summary };
        });
    return Results.Ok(list);
});

app.MapGet("/reports/{name}/{file}", (string name, string file) =>
{
    if (!IsSafeName(name) || !ReportFiles.Served.Contains(file))
        return Results.NotFound();
    var path = Path.Combine(reportsRoot, name, file);
    if (!File.Exists(path)) return Results.NotFound();
    var type = file.EndsWith(".html") ? "text/html; charset=utf-8" : file.EndsWith(".json") ? "application/json" : "text/markdown; charset=utf-8";
    return Results.File(path, type, file.EndsWith(".html") ? null : $"{name}-{file}");
});

app.MapDelete("/api/reports/{name}", (string name) =>
{
    if (!IsSafeName(name)) return Results.NotFound();
    var dir = Path.Combine(reportsRoot, name);
    if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
    return Results.Ok();
});

// ---------------------------------------------------------------- Kurallar
app.MapGet("/api/rules", (string? source) =>
{
    var o = new ScanOptions { SourcePath = string.IsNullOrWhiteSpace(source) ? null : source };
    var warnings = new List<string>();
    Log.Sink = warnings.Add;
    var rules = ScanRunner.LoadRules(o);
    Log.Sink = null;

    var items = rules.Rules.Select(r => new { r.Id, r.Title, severity = r.SeverityValue.ToString(), type = r.Category.ToUpperInvariant(), detail = string.Join(" | ", r.Patterns) })
        .Concat(rules.MethodRules.Select(m => new { m.Id, m.Title, severity = m.SeverityValue.ToString(), type = "ROSLYN", detail = string.Join(" | ", new[] { m.Name is null ? null : "ad: " + m.Name, m.HasAttribute.Count > 0 ? "öznitelik: " + string.Join(", ", m.HasAttribute) : null, m.HttpMethods.Count > 0 ? "fiil: " + string.Join(",", m.HttpMethods) : null, m.Parameter is null ? null : "parametre: " + (m.Parameter.Name ?? m.Parameter.Type) }.Where(x => x is not null)) }))
        .Concat(rules.Sinks.Select(s => new { s.Id, s.Title, severity = s.SeverityValue.ToString(), type = "TAINT:" + s.Kind, detail = string.Join(", ", s.Methods.Concat(s.ObjectCreations)) }))
        .Concat(rules.Dast.Select(d => new { d.Id, d.Title, severity = d.SeverityValue.ToString(), type = "DAST", detail = string.Join("  ", d.Payloads) }))
        .Concat(rules.Packages.Select(p => new { Id = string.IsNullOrEmpty(p.Id) ? p.Name : p.Id, Title = p.Message, severity = SeverityParser.Parse(p.Severity).ToString(), type = "EOL:" + p.Ecosystem, detail = p.Name + (p.Below is null ? "" : " < " + p.Below) }))
        .Concat(rules.Images.Select(i => new { Id = string.IsNullOrEmpty(i.Id) ? i.Pattern : i.Id, Title = i.Message, severity = SeverityParser.Parse(i.Severity).ToString(), type = "EOL:Image", detail = i.Pattern }))
        .OrderBy(x => x.type).ThenBy(x => x.Id)
        .ToList();

    return Results.Ok(new
    {
        files = rules.LoadedFiles,
        builtInDir = RuleLoader.BuiltInDir,
        userDir = RuleLoader.UserDir,
        builtIn = rules.Builtin.OrderBy(b => b.Id, StringComparer.Ordinal).Select(b => $"{b.Id} — {b.Title}").ToArray(),
        warnings,
        items
    });
});

app.MapGet("/api/rules/user", () =>
{
    if (!Directory.Exists(RuleLoader.UserDir)) return Results.Ok(Array.Empty<object>());
    var files = Directory.GetFiles(RuleLoader.UserDir, "*.y*ml", SearchOption.TopDirectoryOnly)
        .Select(f => new { name = Path.GetFileName(f), content = File.ReadAllText(f) });
    return Results.Ok(files);
});

app.MapPost("/api/rules/validate", (RuleFileRequest req) =>
{
    var error = RuleLoader.Validate(req.Content ?? "", out var pack);
    return Results.Ok(new { ok = error is null, error, counts = Counts(pack) });
});

app.MapPost("/api/rules/user", (RuleFileRequest req) =>
{
    var fileName = (req.Name ?? "").Trim();
    if (!fileName.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) && !fileName.EndsWith(".yml", StringComparison.OrdinalIgnoreCase))
        fileName += ".yaml";
    if (!IsSafeName(Path.GetFileNameWithoutExtension(fileName)))
        return Results.BadRequest(new { error = "Dosya adı yalnızca harf, rakam, '-' ve '_' içerebilir." });

    var error = RuleLoader.Validate(req.Content ?? "", out _);
    if (error is not null) return Results.BadRequest(new { error });

    Directory.CreateDirectory(RuleLoader.UserDir);
    var path = Path.Combine(RuleLoader.UserDir, fileName);
    File.WriteAllText(path, req.Content);
    return Results.Ok(new { saved = path });
});

app.MapDelete("/api/rules/user/{name}", (string name) =>
{
    if (!IsSafeName(Path.GetFileNameWithoutExtension(name))) return Results.NotFound();
    var path = Path.Combine(RuleLoader.UserDir, Path.GetFileName(name));
    if (File.Exists(path)) File.Delete(path);
    return Results.Ok();
});

// ---------------------------------------------------------------- Güncelleme
app.MapPost("/api/update", async () =>
{
    var lines = new List<string>();
    Log.Sink = lines.Add;
    try
    {
        await SecScan.Program.UpdateAsync();
    }
    catch (Exception ex)
    {
        lines.Add("HATA: " + ex.GetBaseException().Message);
    }
    finally
    {
        Log.Sink = null;
    }
    return Results.Ok(new { logs = lines });
});

// ---------------------------------------------------------------- Klasör gezgini
app.MapGet("/api/fs", (string? path) =>
{
    if (string.IsNullOrWhiteSpace(path))
    {
        var drives = DriveInfo.GetDrives().Where(d => d.IsReady)
            .Select(d => new { name = d.Name, path = d.RootDirectory.FullName, isProject = false });
        return Results.Ok(new { path = "", parent = (string?)null, dirs = drives });
    }
    if (!Directory.Exists(path)) return Results.BadRequest(new { error = "Klasör bulunamadı." });

    var full = Path.GetFullPath(path);
    var dirs = new List<object>();
    try
    {
        foreach (var d in Directory.GetDirectories(full).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            var n = Path.GetFileName(d);
            if (n.StartsWith('.') || n is "bin" or "obj" or "node_modules") continue;
            bool isProject;
            try { isProject = Directory.EnumerateFiles(d).Any(f => f.EndsWith(".sln") || f.EndsWith(".slnx") || f.EndsWith(".csproj") || f.EndsWith("package.json")); }
            catch (UnauthorizedAccessException) { isProject = false; }
            dirs.Add(new { name = n, path = d, isProject });
        }
    }
    catch (UnauthorizedAccessException)
    {
        return Results.BadRequest(new { error = "Bu klasöre erişim izni yok." });
    }
    return Results.Ok(new { path = full, parent = Directory.GetParent(full)?.FullName ?? "", dirs });
});

app.Lifetime.ApplicationStarted.Register(() =>
{
    Console.WriteLine($"SecScan arayüzü: {Url}  (kapatmak için bu pencereyi kapatın veya Ctrl+C)");
    // Visual Studio tarayıcıyı kendisi açar; komut satırından/çift tıkla başlatıldığında biz açarız.
    if (!app.Environment.IsDevelopment())
    {
        try { Process.Start(new ProcessStartInfo(Url) { UseShellExecute = true }); }
        catch (Exception) { }
    }
});

app.Run();

static string ReportsRoot()
{
    var d = new DirectoryInfo(AppContext.BaseDirectory);
    while (d is not null && !File.Exists(Path.Combine(d.FullName, "SecScan.slnx"))) d = d.Parent;
    var root = d is not null
        ? Path.Combine(d.FullName, "reports")
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecScan", "reports");
    Directory.CreateDirectory(root);
    return root;
}

static string Sanitize(string s)
{
    var clean = new string(s.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' ? c : '-').ToArray()).Trim('-');
    return clean.Length == 0 ? "scan" : clean;
}

static bool IsSafeName(string s) => s.Length > 0 && s.All(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.') && !s.Contains("..");

static object? Counts(RulePack? p) => p is null ? null : new
{
    rules = p.Rules.Count, methodRules = p.MethodRules.Count, sinks = p.Sinks.Count, dast = p.Dast.Count, packages = p.Packages.Count, images = p.Images.Count,
    sanitizers = p.Sanitizers.Sum(x => x.Value.Count), validators = p.Validators.Sum(x => x.Value.Count),
    sources = p.Sources.Count, sensitivePaths = p.SensitivePaths.Count
};

static object ConnectionDto(RepoConnection c) => new
{
    c.Id, c.Provider, c.Name, c.BaseUrl, c.Username, c.Workspace, c.TokenHint, c.CreatedAt
};

record ScanRequest(string? Source, bool Sast, bool Sca, bool Config, bool Dast, string? Target, string? OpenApi, string? Token,
    bool Active, bool Unsafe, bool Insecure, bool Offline, string? MinSeverity, string? Excludes, int? DelayMs,
    string? SourceType = null, string? ConnectionId = null, string? Repo = null, string? Branch = null);

record ConnectionRequest(string? Id, RepoProvider Provider, string? Name, string? BaseUrl, string? Username, string? Workspace, string? Token);

record RuleFileRequest(string? Name, string? Content);

sealed class ScanJob
{
    private readonly List<string> _logs = new();
    public required string Id { get; init; }
    public required string Source { get; init; }
    public required string ReportName { get; init; }
    public string Status { get; set; } = "running";
    public Dictionary<string, int>? Summary { get; set; }
    public CancellationTokenSource Cts { get; } = new();

    public void Add(string line)
    {
        lock (_logs) _logs.Add(line);
    }

    public int LogCount
    {
        get { lock (_logs) return _logs.Count; }
    }

    public List<string> LogsFrom(int start)
    {
        lock (_logs) return start >= _logs.Count ? new List<string>() : _logs.GetRange(start, _logs.Count - start);
    }
}
