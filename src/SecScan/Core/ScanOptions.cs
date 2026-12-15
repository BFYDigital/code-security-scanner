namespace SecScan.Core;

public sealed class ScanOptions
{
    public string? SourcePath { get; set; }
    /// <summary>Shown in reports instead of <see cref="SourcePath"/> (e.g. a repository URL for a temporary clone).</summary>
    public string? SourceLabel { get; set; }
    public bool Sast { get; set; } = true;
    public bool Sca { get; set; } = true;
    public bool Config { get; set; } = true;
    public bool Dast { get; set; }

    public string? Target { get; set; }
    public string? OpenApi { get; set; }
    public string? Token { get; set; }
    public bool DastUnsafe { get; set; }
    public bool DastActive { get; set; }
    public int DastDelayMs { get; set; } = 50;
    public bool DastInsecureTls { get; set; }

    public bool Offline { get; set; }
    public string OutputDir { get; set; } = "secscan-report";
    public HashSet<string> Formats { get; set; } = new(StringComparer.OrdinalIgnoreCase) { "html", "md" };
    public List<string> ExtraRuleDirs { get; } = new();
    /// <summary>Kullanıcının uygulama verisi klasöründeki kuralları yükleme (testler ve kabul ölçümü için yalıtım).</summary>
    public bool IgnoreUserRules { get; set; }
    public List<string> Excludes { get; } = new();
    public Severity MinSeverity { get; set; } = Severity.Info;
    public Severity? FailOn { get; set; }
    public bool Verbose { get; set; }
}

public static class Log
{
    public static bool Verbose { get; set; }

    private static readonly AsyncLocal<Action<string>?> SinkLocal = new();

    /// <summary>When set (per async flow), log lines go to this sink instead of the console. Used by the web UI.</summary>
    public static Action<string>? Sink
    {
        get => SinkLocal.Value;
        set => SinkLocal.Value = value;
    }

    public static void Info(string msg)
    {
        if (Sink is { } s) s(msg);
        else Console.WriteLine(msg);
    }

    public static void Debug(string msg)
    {
        if (Verbose) Info("  [debug] " + msg);
    }

    public static void Warn(string msg)
    {
        if (Sink is { } s)
        {
            s("  [uyarı] " + msg);
            return;
        }
        var old = Console.ForegroundColor;
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("  [uyarı] " + msg);
        Console.ForegroundColor = old;
    }
}
