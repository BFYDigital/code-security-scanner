namespace SecScan.Tests.Acceptance;

/// <summary>
/// Yalnız yerelde çalışan kabul ölçümü: <see cref="Variable"/> ortam değişkeni repo dışındaki
/// beklenti dosyasının yolunu vermiyorsa test atlanır (CI'da her zaman atlanır).
/// </summary>
public sealed class AcceptanceFactAttribute : FactAttribute
{
    public const string Variable = "SECSCAN_ACCEPTANCE";

    public AcceptanceFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(Variable)))
            Skip = $"{Variable} tanımlı değil";
    }
}
