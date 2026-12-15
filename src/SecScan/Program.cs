using System.Diagnostics;
using System.Text;
using SecScan.Analyzers;
using SecScan.Analyzers.CSharp;
using SecScan.Core;
using SecScan.Dast;
using SecScan.Reporting;
using SecScan.Rules;
using SecScan.Sca;

namespace SecScan;

public static class Program
{
    private const string Usage = """
SecScan - SAST / SCA / Config / DAST güvenlik tarayıcı

Kullanım:
  secscan scan <kaynak-klasör> [seçenekler]     Kaynağı (ve --target verilirse çalışan uygulamayı) tara
  secscan dast --target <url> [--src <klasör>]   Yalnızca dinamik test
  secscan report --raw <dosya> [seçenekler]      Ham sonuç dosyasından (secscan-raw.json) kaynağa ihtiyaç duymadan yeniden rapor üret
  secscan update                                 CISA KEV / OSV önbelleğini ve uzak kural paketlerini güncelle
  secscan rules list [--rules <klasör>]          Yüklü kuralları listele
  secscan rules add <dosya|url>                  Kullanıcı kural klasörüne YAML kural paketi ekle
  secscan rules test [<klasör>] [--rules <k>]    Kural klasörlerindeki tests/ örnekleriyle kuralları doğrula
                                                 (klasör verilirse kurallar da oradan yüklenir)

Rapor seçenekleri (report --raw):
  --out <klasör>                Rapor klasörü (varsayılan: ham dosyanın klasörü)
  --format, --min-severity, --fail-on, --rules  scan ile aynı
  --ignore-user-rules           Kullanıcı kural klasörünü yükleme

Tarama seçenekleri:
  --only sast,sca,config,dast   Çalışacak modüller (varsayılan: sast,sca,config; --target varsa +dast)
  --out <klasör>                Rapor klasörü (varsayılan: ./secscan-report)
  --format html,md,json         Rapor formatları (varsayılan: html,md)
  --rules <klasör>              Ek kural klasörü (birden çok kez verilebilir)
  --exclude <glob>              Hariç tutulacak yollar (örn. **/Tests/**)
  --min-severity <seviye>       info|low|medium|high|critical altını raporlama
  --fail-on <seviye>            Bu seviyede bulgu varsa çıkış kodu 1 (CI için)
  --offline                     İnternete çıkma, yalnızca önbellek ve yerel kurallar
  -v, --verbose                 Ayrıntılı log

DAST seçenekleri (yalnızca yetkili olduğunuz sistemlerde kullanın):
  --target <url>                Çalışan API'nin taban adresi (örn. https://localhost:5001/)
  --openapi <url|dosya>         Swagger/OpenAPI JSON (endpoint keşfi için)
  --token <jwt>                 Yetkili testler ve JWT manipülasyon testleri için Bearer token
  --unsafe                      GET dışı metotlarla (POST/PUT/DELETE) yetki testi yap
  --active                      Enjeksiyon payload'ları gönder (SQLi, XSS, path traversal ...)
  --delay <ms>                  İstekler arası bekleme (varsayılan 50)
  --insecure                    TLS sertifika doğrulamasını kapat (test ortamı)
""";

    public static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            Console.WriteLine(Usage);
            return 0;
        }

        try
        {
            return args[0] switch
            {
                "scan" => await ScanAsync(ParseOptions(args.Skip(1).ToArray(), requireSource: true)),
                "dast" => await ScanAsync(ParseDast(args.Skip(1).ToArray())),
                "report" => await ReportAsync(args),
                "update" => await UpdateAsync(),
                "rules" when args.Length > 1 && args[1] == "list" => ListRules(ParseOptions(args.Skip(2).ToArray(), requireSource: false)),
                "rules" when args.Length > 2 && args[1] == "add" => await AddRulesAsync(args[2]),
                "rules" when args.Length > 1 && args[1] == "test" => await TestRulesAsync(args.Skip(2).ToArray()),
                _ => Fail("Bilinmeyen komut. 'secscan --help' ile kullanımı görün.")
            };
        }
        catch (ArgumentException ex)
        {
            return Fail(ex.Message);
        }
    }

    private static int Fail(string msg)
    {
        Console.Error.WriteLine("Hata: " + msg);
        return 2;
    }

    private static ScanOptions ParseDast(string[] args)
    {
        var o = ParseOptions(args, requireSource: false);
        if (o.Target is null) throw new ArgumentException("--target gerekli.");
        o.Sast = o.Sca = o.Config = false;
        o.Dast = true;
        return o;
    }

    internal static ScanOptions ParseOptions(string[] args, bool requireSource)
    {
        var o = new ScanOptions();
        string? only = null;
        for (var i = 0; i < args.Length; i++)
        {
            string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{args[i]} için değer eksik.");
            switch (args[i])
            {
                case "--only": only = Next(); break;
                case "--out": o.OutputDir = Next(); break;
                case "--format": o.Formats = Next().Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.OrdinalIgnoreCase); break;
                case "--rules": o.ExtraRuleDirs.Add(Next()); break;
                case "--exclude": o.Excludes.Add(Next()); break;
                case "--min-severity": o.MinSeverity = SeverityParser.Parse(Next(), Severity.Info); break;
                case "--fail-on": o.FailOn = SeverityParser.Parse(Next(), Severity.High); break;
                case "--offline": o.Offline = true; break;
                case "-v" or "--verbose": o.Verbose = true; break;
                case "--target": o.Target = Next(); break;
                case "--src": o.SourcePath = Next(); break;
                case "--openapi": o.OpenApi = Next(); break;
                case "--token": o.Token = Next(); break;
                case "--unsafe": o.DastUnsafe = true; break;
                case "--active": o.DastActive = true; break;
                case "--delay": o.DastDelayMs = int.Parse(Next()); break;
                case "--insecure": o.DastInsecureTls = true; break;
                default:
                    if (args[i].StartsWith('-')) throw new ArgumentException($"Bilinmeyen seçenek: {args[i]}");
                    o.SourcePath = args[i];
                    break;
            }
        }

        if (requireSource && o.SourcePath is null) throw new ArgumentException("Taranacak kaynak klasörü belirtin.");
        if (o.SourcePath is not null && !Directory.Exists(o.SourcePath) && !File.Exists(o.SourcePath))
            throw new ArgumentException($"Kaynak bulunamadı: {o.SourcePath}");

        o.Dast = o.Target is not null;
        if (only is not null)
        {
            var set = only.Split(',', StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
            o.Sast = set.Contains("sast");
            o.Sca = set.Contains("sca");
            o.Config = set.Contains("config");
            o.Dast = set.Contains("dast");
            if (o.Dast && o.Target is null) throw new ArgumentException("dast modülü için --target gerekli.");
        }
        Log.Verbose = o.Verbose;
        return o;
    }

    private static RuleSet LoadRules(ScanOptions o) => ScanRunner.LoadRules(o);

    private static async Task<int> ScanAsync(ScanOptions o)
    {
        var raw = await ScanRunner.ScanAsync(o);
        var model = Triage.Triage.Build(raw, new Triage.TriageOptions { MinSeverity = o.MinSeverity });
        var result = model.Result;
        PrintSummary(result);
        foreach (var path in Reporter.Write(model, o.OutputDir, o.Formats))
            Log.Info($"Rapor: {path}");
        Log.Info($"Ham sonuç: {RawStore.Write(raw, o.OutputDir)}");

        return o.FailOn is { } failOn && Triage.Triage.FailsOn(result, failOn) ? 1 : 0;
    }

    /// <summary><c>secscan report --raw &lt;dosya&gt;</c>: ham sonuçtan, kaynak klasörü olmadan rapor üretir.</summary>
    public static Task<int> ReportAsync(string[] args) => Task.FromResult(Report(args));

    /// <summary>Ham sonucun kural/kaynak seçimini yeniden kurar; mevcut olmayan klasörler atlanır.</summary>
    internal static ScanOptions ReportOptionsFor(RawResult raw, IEnumerable<string> extraRuleDirs, bool ignoreUserRules)
    {
        var o = new ScanOptions { IgnoreUserRules = raw.IgnoreUserRules || ignoreUserRules };
        foreach (var d in (raw.ExtraRuleDirs ?? new List<string>()).Where(Directory.Exists)) o.ExtraRuleDirs.Add(d);
        foreach (var d in extraRuleDirs) o.ExtraRuleDirs.Add(d);
        if (raw.SourcePath is not null && Directory.Exists(raw.SourcePath)) o.SourcePath = raw.SourcePath;
        return o;
    }

    private static int Report(string[] args)
    {
        try
        {
            string? rawPath = null, outDir = null;
            var formats = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "html", "md" };
            var min = Severity.Info;
            Severity? failOn = null;
            var extra = new List<string>();
            var ignoreUser = false;
            for (var i = 1; i < args.Length; i++)
            {
                string Next() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{args[i]} için değer eksik.");
                switch (args[i])
                {
                    case "--raw": rawPath = Next(); break;
                    case "--out": outDir = Next(); break;
                    case "--format": formats = Next().Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.OrdinalIgnoreCase); break;
                    case "--rules": extra.Add(Next()); break;
                    case "--ignore-user-rules": ignoreUser = true; break;
                    case "--min-severity": min = SeverityParser.Parse(Next(), Severity.Info); break;
                    case "--fail-on": failOn = SeverityParser.Parse(Next(), Severity.High); break;
                    case "-v" or "--verbose": Log.Verbose = true; break;
                    default: throw new ArgumentException($"Bilinmeyen seçenek: {args[i]}");
                }
            }
            if (rawPath is null) throw new ArgumentException("--raw <dosya> gerekli.");

            var raw = RawStore.Read(rawPath);
            outDir ??= Path.GetDirectoryName(Path.GetFullPath(rawPath))!;
            var o = ReportOptionsFor(raw, extra, ignoreUser);

            var rules = ScanRunner.LoadRules(o);
            // Taramada proje kuralları (.secscan/rules) yüklendiyse ve klasör artık yoksa (arayüz klonu siler) ekibin metinleri
            // ve aileleri yalnız ham dosyada kalmıştır: her kimlik için ham dosyadaki metin kullanılır, yeniden yüklenen yerleşik/kullanıcı metni ezmez.
            var projectRulesGone = raw.ProjectRulesLoaded && !ScanRunner.ProjectRulesAvailable(o);
            var texts = new Dictionary<string, RuleText>(StringComparer.OrdinalIgnoreCase);
            foreach (var id in raw.Findings.Select(f => f.RuleId).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (projectRulesGone && raw.Rules.TryGetValue(id, out var saved)) texts[id] = saved;
                else if (rules.TextOf(id) is { } t || raw.Rules.TryGetValue(id, out t)) texts[id] = t!;
            }

            var model = Triage.Triage.Build(raw, new Triage.TriageOptions { MinSeverity = min, RuleTexts = texts });
            var result = model.Result;
            // Proje kuralları klasörü yoksa yalnız diğer kural dosyaları karşılaştırılır (klasörün yokluğu tek başına uyarı sebebi değil).
            var rulesChanged = projectRulesGone
                ? raw.OtherRulesDigest is { } other && !string.Equals(rules.Digest, other, StringComparison.Ordinal)
                : !string.Equals(rules.Digest, raw.RulesDigest, StringComparison.Ordinal);
            if (rulesChanged)
            {
                const string warning = "Kurallar taramadan sonra değişti; bazı değişiklikler için yeniden tarayın.";
                result.Warnings.Add(warning);
                Log.Warn(warning);
            }

            PrintSummary(result);
            foreach (var path in Reporter.Write(model, outDir, formats))
                Log.Info($"Rapor: {path}");
            return failOn is { } f && Triage.Triage.FailsOn(result, f) ? 1 : 0;
        }
        catch (Exception ex) when (ex is ArgumentException or RawSchemaException)
        {
            return Fail(ex.Message);
        }
    }

    private static void PrintSummary(ScanResult r)
    {
        Console.WriteLine();
        Console.WriteLine($"Toplam {r.Findings.Count} bulgu ({r.Duration.TotalSeconds:0.0} sn):");
        foreach (var s in Enum.GetValues<Severity>().Reverse())
        {
            var c = r.Count(s);
            var old = Console.ForegroundColor;
            Console.ForegroundColor = s switch
            {
                Severity.Critical => ConsoleColor.Red, Severity.High => ConsoleColor.DarkYellow, Severity.Medium => ConsoleColor.Yellow,
                Severity.Low => ConsoleColor.Cyan, _ => ConsoleColor.Gray
            };
            var u = r.CountUnused(s);
            Console.WriteLine($"  {s,-9} {c}{(u > 0 ? $"  ({u} kullanılmayan kodda)" : "")}");
            Console.ForegroundColor = old;
        }
        foreach (var f in r.Ordered.Where(f => f.Severity >= Severity.High).Take(25))
            Console.WriteLine($"  [{f.Severity}] {f.RuleId} {f.Title} -> {f.Location}{(f.Unused ? $"  [KULLANILMIYOR: {f.UnusedMember}]" : "")}");
        Console.WriteLine();
    }

    public static async Task<int> UpdateAsync()
    {
        using var intel = new ThreatIntel(offline: false);
        Log.Info("CISA KEV kataloğu indiriliyor…");
        var kev = await intel.GetKevAsync(forceRefresh: true);
        Log.Info($"  {kev.Count} aktif istismar edilen zafiyet kaydı.");

        var osvDir = Path.Combine(ThreatIntel.CacheDir, "osv");
        if (Directory.Exists(osvDir))
        {
            var removed = 0;
            foreach (var f in Directory.GetFiles(osvDir, "q-*.json")) { File.Delete(f); removed++; }
            Log.Info($"  OSV sorgu önbelleği temizlendi ({removed} kayıt); sonraki taramada güncel veriler çekilecek.");
        }

        var rules = RuleLoader.Load(RuleLoader.DefaultDirs(Array.Empty<string>()));
        var sources = rules.RemoteRulePacks.ToList();
        var sourcesFile = Path.Combine(RuleLoader.UserDir, "sources.txt");
        if (File.Exists(sourcesFile)) sources.AddRange(File.ReadAllLines(sourcesFile).Where(l => l.StartsWith("http")));

        using var http = new HttpClient();
        foreach (var url in sources.Distinct())
        {
            try
            {
                var text = await http.GetStringAsync(url);
                var target = Path.Combine(RuleLoader.UserDir, "remote", SafeName(url));
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                await File.WriteAllTextAsync(target, text);
                Log.Info($"  Kural paketi güncellendi: {url}");
            }
            catch (Exception ex)
            {
                Log.Warn($"Kural paketi indirilemedi {url}: {ex.GetBaseException().Message}");
            }
        }
        Log.Info("Güncelleme tamamlandı.");
        return 0;
    }

    private static async Task<int> AddRulesAsync(string source)
    {
        Directory.CreateDirectory(RuleLoader.UserDir);
        if (source.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            using var http = new HttpClient();
            var text = await http.GetStringAsync(source);
            var target = Path.Combine(RuleLoader.UserDir, "remote", SafeName(source));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            await File.WriteAllTextAsync(target, text);
            await File.AppendAllLinesAsync(Path.Combine(RuleLoader.UserDir, "sources.txt"), new[] { source });
            Log.Info($"Eklendi: {target} ('secscan update' ile güncel tutulur)");
        }
        else
        {
            if (!File.Exists(source)) return Fail($"Dosya bulunamadı: {source}");
            var target = Path.Combine(RuleLoader.UserDir, Path.GetFileName(source));
            File.Copy(source, target, overwrite: true);
            Log.Info($"Eklendi: {target}");
        }

        var check = RuleLoader.Load(new[] { RuleLoader.UserDir });
        Log.Info($"Kullanıcı kuralları: {check.Rules.Count} desen, {check.Sinks.Count} sink, {check.Dast.Count} DAST, {check.Packages.Count} paket kuralı.");
        return 0;
    }

    private static string SafeName(string url) =>
        string.Concat(new Uri(url).AbsolutePath.Trim('/').Replace('/', '_').Split(Path.GetInvalidFileNameChars())) is { Length: > 0 } n
            ? (n.EndsWith(".yaml") || n.EndsWith(".yml") ? n : n + ".yaml")
            : "remote.yaml";

    private static async Task<int> TestRulesAsync(string[] args)
    {
        string? path = null;
        var extra = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--rules" && i + 1 < args.Length) extra.Add(args[++i]);
            else if (args[i].StartsWith('-')) return Fail($"Bilinmeyen seçenek: {args[i]}");
            else path = args[i];
        }

        List<string> dirs;
        if (path is not null)
        {
            if (!Directory.Exists(path)) return Fail($"Klasör bulunamadı: {path}");
            dirs = RuleTester.FindTestDirs(path);
            // Kaynaktaki güncel kurallar kurulu kopyayı ezsin (aynı id sonra yükleneni kullanır)
            var root = Path.GetFileName(Path.GetFullPath(path)).Equals("tests", StringComparison.OrdinalIgnoreCase)
                ? Directory.GetParent(Path.GetFullPath(path))!.FullName : path;
            extra.Insert(0, root);
        }
        else
        {
            dirs = RuleLoader.DefaultDirs(extra).SelectMany(RuleTester.FindTestDirs).Distinct().ToList();
        }
        if (dirs.Count == 0) return Fail("Test klasörü (tests/) bulunamadı.");

        foreach (var d in dirs) Console.WriteLine("Test klasörü: " + d);
        var report = await RuleTester.RunAsync(dirs, extra);
        Console.WriteLine();
        foreach (var w in report.Warnings) Console.WriteLine(w);

        var old = Console.ForegroundColor;
        foreach (var f in report.Failures)
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("  HATA  " + f);
        }
        Console.ForegroundColor = old;
        if (report.Untested.Count > 0)
            Console.WriteLine($"\nTesti olmayan kurallar ({report.Untested.Count}): {string.Join(", ", report.Untested)}");

        Console.ForegroundColor = report.Success ? ConsoleColor.Green : ConsoleColor.Red;
        Console.WriteLine($"\n{report.Expectations} beklenti, {report.TestedRules} kural, {report.Failures.Count} hata -> {(report.Success ? "BAŞARILI" : "BAŞARISIZ")}");
        Console.ForegroundColor = old;
        return report.Success ? 0 : 1;
    }

    private static int ListRules(ScanOptions o)
    {
        var rules = LoadRules(o);
        Console.WriteLine("Kural dosyaları:");
        foreach (var f in rules.LoadedFiles) Console.WriteLine("  " + f);
        Console.WriteLine();
        Console.WriteLine("Yerleşik analizörler:");
        foreach (var b in rules.Builtin.OrderBy(b => b.Id, StringComparer.Ordinal)) Console.WriteLine($"  {b.Id} — {b.Title}");
        foreach (var r in rules.Rules.OrderBy(r => r.Id)) Console.WriteLine($"  {r.Id,-24} {r.SeverityValue,-8} {r.Category,-6} {r.Title}");
        foreach (var m in rules.MethodRules.OrderBy(r => r.Id)) Console.WriteLine($"  {m.Id,-24} {m.SeverityValue,-8} ROSLYN {m.Title}");
        foreach (var s in rules.Sinks.OrderBy(r => r.Id)) Console.WriteLine($"  {s.Id,-24} {s.SeverityValue,-8} TAINT  {s.Title} [{s.Kind}]");
        foreach (var d in rules.Dast.OrderBy(r => r.Id)) Console.WriteLine($"  {d.Id,-24} {d.SeverityValue,-8} DAST   {d.Title}");
        Console.WriteLine($"  + {rules.Packages.Count} EOL paket kuralı, {rules.Frameworks.Count} EOL framework kuralı, {rules.Images.Count} EOL imaj kuralı, {rules.SensitivePaths.Count} hassas yol");
        return 0;
    }
}
