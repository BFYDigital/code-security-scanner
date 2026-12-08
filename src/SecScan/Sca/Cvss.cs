namespace SecScan.Sca;

/// <summary>CVSS v3.x base score calculator (FIRST specification).</summary>
public static class Cvss
{
    public static double? BaseScoreV3(string vector)
    {
        if (!vector.StartsWith("CVSS:3", StringComparison.OrdinalIgnoreCase)) return null;
        var m = vector.Split('/').Skip(1).Select(p => p.Split(':')).Where(p => p.Length == 2)
            .ToDictionary(p => p[0], p => p[1]);
        try
        {
            var scopeChanged = m["S"] == "C";
            var av = m["AV"] switch { "N" => 0.85, "A" => 0.62, "L" => 0.55, _ => 0.2 };
            var ac = m["AC"] == "L" ? 0.77 : 0.44;
            var pr = m["PR"] switch { "N" => 0.85, "L" => scopeChanged ? 0.68 : 0.62, _ => scopeChanged ? 0.5 : 0.27 };
            var ui = m["UI"] == "N" ? 0.85 : 0.62;
            double Cia(string k) => m[k] switch { "H" => 0.56, "L" => 0.22, _ => 0 };
            var iss = 1 - (1 - Cia("C")) * (1 - Cia("I")) * (1 - Cia("A"));
            var impact = scopeChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.Pow(iss - 0.02, 15) : 6.42 * iss;
            var exploitability = 8.22 * av * ac * pr * ui;
            if (impact <= 0) return 0;
            var raw = scopeChanged ? Math.Min(1.08 * (impact + exploitability), 10) : Math.Min(impact + exploitability, 10);
            return RoundUp(raw);
        }
        catch (KeyNotFoundException)
        {
            return null;
        }
    }

    private static double RoundUp(double d)
    {
        var i = (long)Math.Round(d * 100000);
        return i % 10000 == 0 ? i / 100000.0 : (Math.Floor(i / 10000.0) + 1) / 10.0;
    }

    public static Core.Severity FromScore(double score) => score switch
    {
        >= 9.0 => Core.Severity.Critical,
        >= 7.0 => Core.Severity.High,
        >= 4.0 => Core.Severity.Medium,
        > 0 => Core.Severity.Low,
        _ => Core.Severity.Info
    };
}
