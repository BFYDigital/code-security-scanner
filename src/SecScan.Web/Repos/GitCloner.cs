using System.Diagnostics;
using System.Text;

namespace SecScan.Web.Repos;

/// <summary>Shallow-clones a repository into a temporary folder for scanning.</summary>
public static class GitCloner
{
    public static string TempRoot => Path.Combine(Path.GetTempPath(), "SecScan", "repos");

    public static bool IsValidBranch(string branch) =>
        branch.Length is > 0 and <= 250 && !branch.StartsWith('-') && !branch.Contains("..")
        && branch.All(ch => !char.IsControl(ch) && ch is not (' ' or '~' or '^' or ':' or '?' or '*' or '[' or '\\'));

    public static async Task CloneAsync(string cloneUrl, string? branch, GitCredential cred, string dest, Action<string> log, CancellationToken ct)
    {
        if (branch is not null && !IsValidBranch(branch)) throw new InvalidOperationException("Geçersiz branch adı.");

        var psi = new ProcessStartInfo("git")
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var a in new[] { "clone", "--depth", "1", "--single-branch", "--no-tags" }) psi.ArgumentList.Add(a);
        if (branch is not null) { psi.ArgumentList.Add("--branch"); psi.ArgumentList.Add(branch); }
        psi.ArgumentList.Add("--");
        psi.ArgumentList.Add(cloneUrl);
        psi.ArgumentList.Add(dest);

        // Credentials go through GIT_CONFIG_* env vars (git >= 2.31): not visible in the process command line,
        // not written to .git/config and not passed to credential helpers.
        var basic = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{cred.User}:{cred.Password}"));
        var config = new (string Key, string Value)[]
        {
            ("http.extraHeader", "Authorization: Basic " + basic),
            ("credential.helper", ""),
            ("core.longpaths", "true"),
            ("core.symlinks", "false"),
            ("core.autocrlf", "false"),
        };
        psi.Environment["GIT_CONFIG_COUNT"] = config.Length.ToString();
        for (var i = 0; i < config.Length; i++)
        {
            psi.Environment[$"GIT_CONFIG_KEY_{i}"] = config[i].Key;
            psi.Environment[$"GIT_CONFIG_VALUE_{i}"] = config[i].Value;
        }
        psi.Environment["GIT_TERMINAL_PROMPT"] = "0";
        psi.Environment["GCM_INTERACTIVE"] = "never";
        psi.Environment["GIT_LFS_SKIP_SMUDGE"] = "1";

        Process proc;
        try { proc = Process.Start(psi) ?? throw new InvalidOperationException("git başlatılamadı."); }
        catch (System.ComponentModel.Win32Exception)
        {
            throw new InvalidOperationException("git bulunamadı. Repository taramak için Git kurulu ve PATH'te olmalı (https://git-scm.com).");
        }

        using (proc)
        {
            var stderr = new StringBuilder();
            proc.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (stderr) stderr.AppendLine(e.Data); };
            proc.OutputDataReceived += (_, _) => { };
            proc.BeginErrorReadLine();
            proc.BeginOutputReadLine();
            try
            {
                await proc.WaitForExitAsync(ct);
            }
            catch (OperationCanceledException)
            {
                try { proc.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                throw;
            }

            string err;
            lock (stderr) err = Mask(stderr.ToString(), cred.Password, basic);
            if (proc.ExitCode != 0)
            {
                var lines = err.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                var reason = lines.LastOrDefault(l => l.StartsWith("fatal:", StringComparison.OrdinalIgnoreCase)) ?? lines.LastOrDefault() ?? "";
                throw new InvalidOperationException($"git clone başarısız (kod {proc.ExitCode}): {reason}");
            }
        }
        log("  Klonlandı.");
    }

    /// <summary>Deletes a clone; git object files are read-only on Windows, so attributes are cleared first.</summary>
    public static void TryDelete(string dir)
    {
        if (!Directory.Exists(dir)) return;
        try
        {
            foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
                File.SetAttributes(f, FileAttributes.Normal);
            Directory.Delete(dir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>Removes clones left behind by a previous run that was killed mid-scan.</summary>
    public static void CleanupStale()
    {
        if (!Directory.Exists(TempRoot)) return;
        foreach (var d in Directory.GetDirectories(TempRoot)) TryDelete(d);
    }

    private static string Mask(string s, params string[] secrets)
    {
        foreach (var x in secrets.Where(x => x.Length > 0)) s = s.Replace(x, "***");
        return s;
    }
}
