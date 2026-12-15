using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace SecScan.Tests.Acceptance;

/// <summary>Kabul beklentileri. Dosya repo dışında tutulur; müşteri ayrıntısı içerebilir.</summary>
public sealed class Expectations
{
    public string Source { get; set; } = "";
    /// <summary>Ölçüm raporunun ekleneceği Markdown dosyası (isteğe bağlı).</summary>
    public string? Output { get; set; }
    /// <summary>Ham sonucun yazılacağı klasör (isteğe bağlı, repo dışı); <c>secscan-raw.json</c> oraya yazılır.</summary>
    public string? RawOutput { get; set; }
    /// <summary>Önceki bir ham dosyanın yolu (isteğe bağlı, repo dışı, şema 1 kabul edilir); fark ölçüm dosyasına eklenir.</summary>
    public string? CompareWith { get; set; }
    public List<string> RuleDirs { get; set; } = new();
    public List<ExpectedItem> Items { get; set; } = new();
    public List<NegativeItem> Negatives { get; set; } = new();

    public static Expectations Load(string path) => Parse(File.ReadAllText(path));

    public static Expectations Parse(string yaml) => new DeserializerBuilder()
        .WithNamingConvention(HyphenatedNamingConvention.Instance)
        .Build()
        .Deserialize<Expectations>(yaml) ?? new Expectations();
}

public sealed class ExpectedItem
{
    public int No { get; set; }
    /// <summary>Bunlardan herhangi biri maddeyi karşılar.</summary>
    public List<string> Rules { get; set; } = new();
    /// <summary>Listedeki önem (critical, high, medium, low, info).</summary>
    public string? Severity { get; set; }
    /// <summary>Bulgunun dosyası için isteğe bağlı glob.</summary>
    public string? File { get; set; }
    /// <summary>Elle kontrol kimliği; elle kontroller gelene kadar madde "bekleniyor" sayılır.</summary>
    public string? Manual { get; set; }
}

public sealed class NegativeItem
{
    public string Name { get; set; } = "";
    public List<string> Rules { get; set; } = new();
    public string? File { get; set; }
}
