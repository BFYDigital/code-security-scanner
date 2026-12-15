namespace SecScan.Reporting;

/// <summary>Arayüzün dışarı sunduğu rapor dosyaları. Ham sonuç dosyası (<c>secscan-raw.json</c>) bilerek burada yoktur.</summary>
public static class ReportFiles
{
    public static readonly IReadOnlyList<string> Served = new[] { "secscan-report.html", "secscan-report.md", "secscan-report.json" };
}
