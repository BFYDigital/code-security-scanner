using System.Reflection;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecScan.Rules;

namespace SecScan.Core;

/// <summary>
/// Taramanın süzülmemiş çıktısı. Sırlar maskelidir (hiçbir sır ve özeti yazılmaz); kural metinleri doldurulmamıştır,
/// yalnız bulgularda geçen kimliklerin metni <see cref="Rules"/> içinde taşınır.
/// </summary>
public sealed class RawResult
{
    public const int CurrentSchema = 2;

    public int SchemaVersion { get; set; } = CurrentSchema;
    public string ToolVersion { get; set; } = RawStore.ToolVersion;
    public string Source { get; set; } = "";
    public string? SourcePath { get; set; }
    public string? Target { get; set; }
    public DateTime StartedAt { get; set; } = DateTime.Now;
    public double DurationSeconds { get; set; }
    public int RuleFiles { get; set; }
    public string RulesDigest { get; set; } = "";
    /// <summary>Taramanın kural klasörü seçimi; <c>report --raw</c> aynı kuralları yeniden yükleyebilsin diye saklanır.</summary>
    public bool IgnoreUserRules { get; set; }
    public List<string> ExtraRuleDirs { get; set; } = new();
    /// <summary>Kaynağın <c>.secscan/rules</c> klasöründen kural yüklendi mi; klasör sonradan silinirse kural metinleri <see cref="Rules"/>'tan alınır.</summary>
    public bool ProjectRulesLoaded { get; set; }
    /// <summary>Proje kurallarının (<c>.secscan/rules</c>) özeti; yüklenmediyse null.</summary>
    public string? ProjectRulesDigest { get; set; }
    /// <summary>Proje kuralları dışındaki kural dosyalarının özeti; eski ham dosyalarda null.</summary>
    public string? OtherRulesDigest { get; set; }
    public List<string> Modules { get; set; } = new();
    public List<Finding> Findings { get; set; } = new();
    public List<EndpointInfo> Endpoints { get; set; } = new();
    /// <summary>Proje modeli (ProjectIndex); kaynak yoksa boş.</summary>
    public List<ProjectInfo> Projects { get; set; } = new();
    /// <summary>Uygulama kimliği → global yetki durumu; SAST çalışmadıysa boş.</summary>
    public Dictionary<string, SecScan.Analyzers.CSharp.GlobalAuthInfo> GlobalAuth { get; set; } = new();
    public Dictionary<string, RuleText> Rules { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
}

public sealed class RawSchemaException(string message) : Exception(message);

public static class RawStore
{
    public const string FileName = "secscan-raw.json";

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    /// <summary>Derlemenin bilgi sürümü; "+commit" soneki atılır (aynı derleme için her zaman aynı değer).</summary>
    public static string ToolVersion { get; } = ResolveVersion();

    private static string ResolveVersion()
    {
        var v = typeof(RawStore).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                ?? typeof(RawStore).Assembly.GetName().Version?.ToString() ?? "0";
        var plus = v.IndexOf('+');
        return plus >= 0 ? v[..plus] : v;
    }

    public static string Write(RawResult raw, string dir)
    {
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, FileName);
        File.WriteAllText(path, JsonSerializer.Serialize(raw, Options), new UTF8Encoding(false));
        return Path.GetFullPath(path);
    }

    public static RawResult Read(string path) => ReadCore(path, RawResult.CurrentSchema);

    /// <summary>Kabul koşucusu için gevşek okuma: şema 1..<see cref="RawResult.CurrentSchema"/> kabul edilir; eksik alanlar boş kalır.</summary>
    internal static RawResult ReadAnySupported(string path) => ReadCore(path, 1);

    private static RawResult ReadCore(string path, int minSchema)
    {
        string json;
        try { json = File.ReadAllText(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw Unreadable(ex.Message);
        }

        try
        {
            int? schema = null;
            using (var doc = JsonDocument.Parse(json))
                if (doc.RootElement.ValueKind == JsonValueKind.Object
                    && doc.RootElement.TryGetProperty(nameof(RawResult.SchemaVersion), out var sv) && sv.TryGetInt32(out var n))
                    schema = n;
            if (schema is null || schema < minSchema || schema > RawResult.CurrentSchema)
                throw new RawSchemaException($"Ham sonuç dosyası bu sürümle uyumsuz (şema {schema?.ToString() ?? "?"}, beklenen {RawResult.CurrentSchema}); yeniden tarama gerekli.");
            var raw = JsonSerializer.Deserialize<RawResult>(json, Options) ?? throw Unreadable("dosya boş");
            // Elle düzenlenmiş veya eski bir yazıcının dosyasında null liste/sözlük alanları boş sayılır.
            raw.ExtraRuleDirs ??= new();
            raw.Modules ??= new();
            raw.Findings ??= new();
            raw.Endpoints ??= new();
            raw.Projects ??= new();
            raw.GlobalAuth ??= new();
            raw.Rules ??= new();
            raw.Warnings ??= new();
            return raw;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
        {
            throw Unreadable(ex.Message);
        }
    }

    private static RawSchemaException Unreadable(string reason) =>
        new($"Ham sonuç dosyası okunamadı: {reason}. Dosya bozuk olabilir; yeniden tarama gerekli.");
}
