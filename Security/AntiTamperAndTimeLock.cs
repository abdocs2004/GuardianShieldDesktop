using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Automation;
using GuardianShieldDesktop.Core;
using Microsoft.Extensions.Hosting;

namespace GuardianShieldDesktop.Security;

public enum WeakeningAction
{
    RemoveKeyword,
    PauseProtection,
    SetLockoutMinutes,
    Uninstall
}

public enum RequestOutcome
{
    AppliedImmediately,
    RequestCreated,
    AlreadyPending,
    Invalid
}

public enum PendingState
{
    Waiting,
    Ready,
    Expired
}

public sealed record PendingView(
    string Id,
    WeakeningAction Action,
    string Payload,
    PendingState State,
    long MsUntilUnlock,
    long MsUntilExpiry);

public sealed class PendingRequest
{
    public string Id { get; set; } = string.Empty;
    public string Action { get; set; } = string.Empty;
    public string Payload { get; set; } = string.Empty;
    public long RequestedAtMono { get; set; }
    public long UnlockAtMono { get; set; }
}

public sealed class GuardianState
{
    /// <summary>Accumulated powered-on milliseconds. Never goes backwards, independent of the Windows clock.</summary>
    public long MonotonicMs { get; set; }

    /// <summary>Last Environment.TickCount64 sample, used to detect reboots (tick counter resets).</summary>
    public long LastTick { get; set; }

    public List<string> CustomKeywords { get; set; } = new();
    public int LockoutMinutes { get; set; } = TimeLock.DefaultLockoutMinutes;
    public long PauseUntilMono { get; set; }
    public long LockoutUntilMono { get; set; }
    public Dictionary<string, long> BrowserLockoutsUntilMono { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public bool Locked { get; set; }
    public bool UninstallInProgress { get; set; }
    public string InstalledExePath { get; set; } = string.Empty;
    public long StreakStartUnixMs { get; set; }
    public long LastIncidentUnixMs { get; set; }
    public int IncidentCount { get; set; }
    public List<PendingRequest> Pending { get; set; } = new();
    public List<string> TamperEvents { get; set; } = new();
}

/// <summary>
/// DPAPI-protected (LocalMachine scope) state shared by the service, watchdog and guardian processes.
/// Time is tracked as accumulated Environment.TickCount64 deltas, so rolling the Windows clock back or forward
/// has no effect. Only powered-on time counts (a shut-down machine does not run the 24-hour clock).
/// </summary>
public static class TimeLockStore
{
    private static readonly string DataDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "GuardianShield");

    private static readonly string StatePath = Path.Combine(DataDir, "state.bin");
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("GuardianShield.State.v1");
    private const string MutexName = @"Global\GuardianShield.StateLock";

    private static readonly object Gate = new();
    private static GuardianState? _cache;
    private static long _cacheTick;
    private static bool _directoryPrepared;

    public static string DataDirectory => DataDir;

    private sealed class StateLock : IDisposable
    {
        private readonly Mutex _mutex;
        private readonly bool _owned;

        public StateLock()
        {
            _mutex = new Mutex(false, MutexName);
            try
            {
                _owned = _mutex.WaitOne(4000);
            }
            catch (AbandonedMutexException)
            {
                _owned = true;
            }
        }

        public void Dispose()
        {
            if (_owned)
            {
                try { _mutex.ReleaseMutex(); } catch (Exception) { }
            }
            _mutex.Dispose();
        }
    }

    /// <summary>Returns a cached snapshot (at most ~1.5 s old). Treat the result as read-only.</summary>
    public static GuardianState Load(bool forceRefresh = false)
    {
        lock (Gate)
        {
            if (!forceRefresh && _cache != null && Environment.TickCount64 - _cacheTick < 1500)
            {
                return _cache;
            }
        }

        GuardianState state;
        using (new StateLock())
        {
            state = ReadUnlocked();
        }

        lock (Gate)
        {
            _cache = state;
            _cacheTick = Environment.TickCount64;
        }
        return state;
    }

    /// <summary>Atomically advances the monotonic clock, applies a change and persists the state.</summary>
    public static void Update(Action<GuardianState> mutate)
    {
        GuardianState state;
        using (new StateLock())
        {
            state = ReadUnlocked();
            Advance(state);
            mutate(state);
            WriteUnlocked(state);
        }

        lock (Gate)
        {
            _cache = state;
            _cacheTick = Environment.TickCount64;
        }
    }

    public static long NowMono(GuardianState state)
    {
        long tick = Environment.TickCount64;
        return state.MonotonicMs + (tick >= state.LastTick ? tick - state.LastTick : tick);
    }

    private static void Advance(GuardianState state)
    {
        long tick = Environment.TickCount64;
        state.MonotonicMs += tick >= state.LastTick ? tick - state.LastTick : tick;
        state.LastTick = tick;
    }

    private static GuardianState ReadUnlocked()
    {
        EnsureDirectory();

        if (File.Exists(StatePath))
        {
            try
            {
                byte[] encrypted = File.ReadAllBytes(StatePath);
                byte[] json = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.LocalMachine);
                var state = JsonSerializer.Deserialize<GuardianState>(json);
                if (state != null)
                {
                    state.LockoutMinutes = Math.Clamp(state.LockoutMinutes, TimeLock.MinLockoutMinutes, TimeLock.MaxLockoutMinutes);
                    var normalizedLockouts = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
                    if (state.BrowserLockoutsUntilMono != null)
                    {
                        foreach (var (browser, untilMono) in state.BrowserLockoutsUntilMono)
                        {
                            string key = (browser ?? string.Empty).Trim().ToLowerInvariant();
                            if (key.Length == 0 || untilMono <= state.MonotonicMs) continue;
                            if (!normalizedLockouts.TryGetValue(key, out long existing) || untilMono > existing)
                            {
                                normalizedLockouts[key] = untilMono;
                            }
                        }
                    }
                    state.BrowserLockoutsUntilMono = normalizedLockouts;
                    return state;
                }
            }
            catch (Exception)
            {
                return CreateFresh("State store was unreadable and has been reset.");
            }
        }

        return CreateFresh(null);
    }

    private static GuardianState CreateFresh(string? tamperNote)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var state = new GuardianState
        {
            LastTick = Environment.TickCount64,
            StreakStartUnixMs = now,
            // If the service is installed, a missing or corrupt state file must not unlock protection.
            Locked = SelfDefense.ServiceExists()
        };

        if (tamperNote != null)
        {
            state.TamperEvents.Add($"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  {tamperNote}");
        }
        return state;
    }

    private static void WriteUnlocked(GuardianState state)
    {
        EnsureDirectory();
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(state);
        byte[] encrypted = ProtectedData.Protect(json, Entropy, DataProtectionScope.LocalMachine);

        string temp = StatePath + ".tmp";
        File.WriteAllBytes(temp, encrypted);
        File.Move(temp, StatePath, true);
    }

    private static void EnsureDirectory()
    {
        Directory.CreateDirectory(DataDir);
        if (_directoryPrepared) return;
        _directoryPrepared = true;

        try
        {
            // Only SYSTEM and Administrators may touch the state folder.
            SelfDefense.RunProcess("icacls.exe",
                $"\"{DataDir}\" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F /T /C /Q",
                out _);
        }
        catch (Exception)
        {
            // Best effort.
        }
    }
}

/// <summary>
/// Strengthening, removing keywords, pausing, and uninstalling execute immediately.
/// Only shortening the browser lockout cooldown while locked becomes a request
/// that can be applied after 24 hours of monotonic time, inside a following 24-hour apply window.
/// </summary>
public static class TimeLock
{
    public const long DelayMs = 86_400_000L;
    public const long ApplyWindowMs = 86_400_000L;
    public const int DefaultLockoutMinutes = 5;
    public const int MinLockoutMinutes = 5;
    public const int MaxLockoutMinutes = 1440;
    public const int DefaultPauseMinutes = 30;

    public static long NowMono(GuardianState state) => TimeLockStore.NowMono(state);

    public static bool AddKeyword(string keyword, TextNormalizerAndMatcher? liveMatcher)
    {
        string cleaned = (keyword ?? string.Empty).Trim();
        if (cleaned.Length < 2 || cleaned.Length > 64) return false;

        TimeLockStore.Update(s =>
        {
            if (!s.CustomKeywords.Contains(cleaned, StringComparer.OrdinalIgnoreCase))
            {
                s.CustomKeywords.Add(cleaned);
            }
        });

        liveMatcher?.AddKeyword(cleaned);
        return true;
    }

    public static RequestOutcome Request(WeakeningAction action, string payload, TextNormalizerAndMatcher? liveMatcher)
    {
        payload ??= string.Empty;
        if (!IsPayloadValid(action, payload)) return RequestOutcome.Invalid;

        GuardianState state = TimeLockStore.Load(true);
        if (!state.Locked || action != WeakeningAction.SetLockoutMinutes)
        {
            ExecuteAction(action, payload, liveMatcher);
            return RequestOutcome.AppliedImmediately;
        }

        if (int.TryParse(payload, out int requestedMinutes))
        {
            int currentMinutes = Math.Clamp(state.LockoutMinutes, MinLockoutMinutes, MaxLockoutMinutes);
            if (requestedMinutes >= currentMinutes)
            {
                ExecuteAction(action, payload, liveMatcher);
                return RequestOutcome.AppliedImmediately;
            }
        }

        string key = action.ToString();
        if (state.Pending.Any(p => p.Action == key && p.Payload == payload))
        {
            return RequestOutcome.AlreadyPending;
        }

        TimeLockStore.Update(s =>
        {
            long now = s.MonotonicMs;
            s.Pending.Add(new PendingRequest
            {
                Id = Guid.NewGuid().ToString("N").Substring(0, 8),
                Action = key,
                Payload = payload,
                RequestedAtMono = now,
                UnlockAtMono = now + DelayMs
            });
        });

        return RequestOutcome.RequestCreated;
    }

    /// <summary>Raising the lockout is instant; lowering it goes through the 24-hour request.</summary>
    public static RequestOutcome SetLockoutMinutes(int minutes, TextNormalizerAndMatcher? liveMatcher)
    {
        if (minutes < MinLockoutMinutes || minutes > MaxLockoutMinutes) return RequestOutcome.Invalid;

        GuardianState state = TimeLockStore.Load(true);
        int currentMinutes = Math.Clamp(state.LockoutMinutes, MinLockoutMinutes, MaxLockoutMinutes);
        if (minutes >= currentMinutes)
        {
            TimeLockStore.Update(s => s.LockoutMinutes = minutes);
            return RequestOutcome.AppliedImmediately;
        }

        return Request(WeakeningAction.SetLockoutMinutes, minutes.ToString(), liveMatcher);
    }

    public static List<PendingView> ListPending()
    {
        GuardianState state = TimeLockStore.Load();
        long now = NowMono(state);
        var views = new List<PendingView>();

        foreach (PendingRequest p in state.Pending)
        {
            if (!Enum.TryParse<WeakeningAction>(p.Action, out var action)) continue;

            long untilUnlock = p.UnlockAtMono - now;
            long untilExpiry = p.UnlockAtMono + ApplyWindowMs - now;
            PendingState st = untilUnlock > 0
                ? PendingState.Waiting
                : (untilExpiry > 0 ? PendingState.Ready : PendingState.Expired);

            views.Add(new PendingView(p.Id, action, p.Payload, st, Math.Max(0, untilUnlock), Math.Max(0, untilExpiry)));
        }

        return views;
    }

    public static void Cancel(string id)
    {
        TimeLockStore.Update(s => s.Pending.RemoveAll(p => p.Id == id));
    }

    public static bool ApplyMatured(string id, TextNormalizerAndMatcher? liveMatcher)
    {
        GuardianState state = TimeLockStore.Load(true);
        PendingRequest? request = state.Pending.FirstOrDefault(p => p.Id == id);
        if (request == null) return false;

        long now = NowMono(state);
        if (now < request.UnlockAtMono || now > request.UnlockAtMono + ApplyWindowMs) return false;
        if (!Enum.TryParse<WeakeningAction>(request.Action, out var action)) return false;

        string payload = request.Payload;
        TimeLockStore.Update(s => s.Pending.RemoveAll(p => p.Id == id));
        ExecuteAction(action, payload, liveMatcher);
        return true;
    }

    internal static void PruneExpired(GuardianState state)
    {
        long now = state.MonotonicMs;
        string lockoutAction = nameof(WeakeningAction.SetLockoutMinutes);
        state.Pending.RemoveAll(p => p.Action != lockoutAction || now > p.UnlockAtMono + ApplyWindowMs);

        if (state.BrowserLockoutsUntilMono != null && state.BrowserLockoutsUntilMono.Count > 0)
        {
            foreach (string expiredKey in state.BrowserLockoutsUntilMono
                         .Where(kv => kv.Value <= now)
                         .Select(kv => kv.Key)
                         .ToList())
            {
                state.BrowserLockoutsUntilMono.Remove(expiredKey);
            }
        }
    }

    private static bool IsPayloadValid(WeakeningAction action, string payload)
    {
        switch (action)
        {
            case WeakeningAction.RemoveKeyword:
                return payload.Trim().Length > 0;
            case WeakeningAction.SetLockoutMinutes:
                return int.TryParse(payload, out int m) && m >= MinLockoutMinutes && m <= MaxLockoutMinutes;
            case WeakeningAction.PauseProtection:
                return payload.Length == 0 || (int.TryParse(payload, out int p) && p > 0 && p <= 240);
            default:
                return true;
        }
    }

    private static void ExecuteAction(WeakeningAction action, string payload, TextNormalizerAndMatcher? liveMatcher)
    {
        switch (action)
        {
            case WeakeningAction.RemoveKeyword:
                TimeLockStore.Update(s =>
                    s.CustomKeywords.RemoveAll(k => string.Equals(k, payload, StringComparison.OrdinalIgnoreCase)));
                liveMatcher?.ReplaceCustomKeywords(TimeLockStore.Load(true).CustomKeywords);
                break;

            case WeakeningAction.PauseProtection:
            {
                int minutes = int.TryParse(payload, out int parsed) && parsed > 0 ? parsed : DefaultPauseMinutes;
                TimeLockStore.Update(s => s.PauseUntilMono = s.MonotonicMs + minutes * 60_000L);
                break;
            }

            case WeakeningAction.SetLockoutMinutes:
            {
                int minutes = int.TryParse(payload, out int parsed) ? parsed : DefaultLockoutMinutes;
                minutes = Math.Clamp(minutes, MinLockoutMinutes, MaxLockoutMinutes);
                TimeLockStore.Update(s => s.LockoutMinutes = minutes);
                break;
            }

            case WeakeningAction.Uninstall:
                SelfDefense.PerformUninstall();
                break;
        }
    }
}

/// <summary>Service install, role mutexes, watchdog logic, tamper-tool guard and uninstall.</summary>
public static class SelfDefense
{
    public const string ServiceName = "GuardianShieldSvc";
    public const string ServiceDisplayName = "GuardianShield Protection Service";
    public const string TaskName = "GuardianShieldGuardian";
    public const string InstallFolderName = "GuardianShield";
    public const string InstalledExeName = "GuardianShieldDesktop.exe";

    public const string RoleGuardian = "Guardian";
    public const string RoleService = "Service";
    public const string RoleWatchdog = "Watchdog";

    private const string RoleMutexPrefix = @"Global\GuardianShield.Role.";
    private const string ShowEventName = @"Global\GuardianShield.ShowWindow";

    private static readonly object RoleGate = new();
    private static readonly Dictionary<string, Mutex> HeldRoles = new();
    private static readonly Dictionary<string, bool> WasAlive = new();
    private static readonly Dictionary<string, long> LastLaunchTick = new();

    private static readonly HashSet<string> TamperTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "taskmgr", "regedit", "mmc", "procexp", "procexp64", "processhacker"
    };

    public static string CurrentExePath => Environment.ProcessPath ?? string.Empty;

    public static string InstallDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), InstallFolderName);

    public static string InstalledExePath => Path.Combine(InstallDirectory, InstalledExeName);

    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    // ------------------------------------------------------------------ Roles

    public static bool TryAcquireRole(string role)
    {
        lock (RoleGate)
        {
            if (HeldRoles.ContainsKey(role)) return true;

            var mutex = new Mutex(false, RoleMutexPrefix + role, out bool createdNew);
            if (!createdNew)
            {
                mutex.Dispose();
                return false;
            }

            HeldRoles[role] = mutex;
            return true;
        }
    }

    public static bool IsRoleAlive(string role)
    {
        lock (RoleGate)
        {
            if (HeldRoles.ContainsKey(role)) return true;
        }

        try
        {
            if (Mutex.TryOpenExisting(RoleMutexPrefix + role, out Mutex? existing))
            {
                existing.Dispose();
                return true;
            }
        }
        catch (Exception)
        {
            // Access problems mean the object exists but is not ours; treat as alive.
            return true;
        }

        return false;
    }

    public static EventWaitHandle CreateShowEvent() =>
        new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName);

    public static void SignalShowWindow()
    {
        try
        {
            if (EventWaitHandle.TryOpenExisting(ShowEventName, out EventWaitHandle? handle))
            {
                using (handle) handle.Set();
            }
        }
        catch (Exception)
        {
            // Nothing to signal.
        }
    }

    // ------------------------------------------------------------------ Process helpers

    public static int RunProcess(string fileName, string arguments, out string output, int timeoutMs = 20000)
    {
        output = string.Empty;
        var startInfo = new ProcessStartInfo(fileName, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var process = Process.Start(startInfo);
        if (process == null) return -1;

        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();

        if (!process.WaitForExit(timeoutMs))
        {
            try { process.Kill(true); } catch (Exception) { }
            output = "timeout";
            return -1;
        }

        Task.WaitAll(stdout, stderr);
        output = stdout.Result + stderr.Result;
        return process.ExitCode;
    }

    private static int RunQuiet(string fileName, string arguments) => RunProcess(fileName, arguments, out _);

    private static string ResolveExe()
    {
        GuardianState state = TimeLockStore.Load();
        if (!string.IsNullOrEmpty(state.InstalledExePath) && File.Exists(state.InstalledExePath)) return state.InstalledExePath;
        if (File.Exists(InstalledExePath)) return InstalledExePath;
        return CurrentExePath;
    }

    private static bool Throttle(string key, long minimumMs)
    {
        long now = Environment.TickCount64;
        lock (RoleGate)
        {
            if (LastLaunchTick.TryGetValue(key, out long last) && now - last < minimumMs) return false;
            LastLaunchTick[key] = now;
            return true;
        }
    }

    public static void LogTamper(string message)
    {
        try
        {
            TimeLockStore.Update(s =>
            {
                s.TamperEvents.Add($"{DateTime.Now:yyyy-MM-dd HH:mm:ss}  {message}");
                while (s.TamperEvents.Count > 60) s.TamperEvents.RemoveAt(0);
            });
        }
        catch (Exception)
        {
            // Logging must never break protection.
        }
    }

    // ------------------------------------------------------------------ Service control

    public static bool ServiceExists()
    {
        try
        {
            using var controller = new ServiceController(ServiceName);
            _ = controller.Status;
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    public static bool ServiceRunning()
    {
        try
        {
            using var controller = new ServiceController(ServiceName);
            return controller.Status == ServiceControllerStatus.Running;
        }
        catch (Exception)
        {
            return false;
        }
    }

    public static bool InstallService(string exePath, out string error)
    {
        error = string.Empty;
        string quotedBinPath = "\"\\\"" + exePath + "\\\" --service\"";
        string verb = ServiceExists() ? "config" : "create";

        int code = RunProcess("sc.exe",
            $"{verb} {ServiceName} binPath= {quotedBinPath} start= auto obj= LocalSystem DisplayName= \"{ServiceDisplayName}\"",
            out string output);
        if (code != 0)
        {
            error = $"sc {verb} failed: {output.Trim()}";
            return false;
        }

        RunQuiet("sc.exe", $"description {ServiceName} \"GuardianShield browser guardian and anti-tamper service.\"");
        RunQuiet("sc.exe", $"failure {ServiceName} reset= 0 actions= restart/1000/restart/1000/restart/1000");
        return true;
    }

    public static bool InstallGuardianTask(string exePath, out string error)
    {
        error = string.Empty;
        string user = SecurityElement.Escape(WindowsIdentity.GetCurrent().Name) ?? string.Empty;
        string command = SecurityElement.Escape(exePath) ?? string.Empty;

        string xml =
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
            "<Task version=\"1.4\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
            "  <RegistrationInfo><Description>GuardianShield guardian (tray + browser shield)</Description></RegistrationInfo>\r\n" +
            $"  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>\r\n" +
            $"  <Principals><Principal id=\"Author\"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
            "  <Settings>\r\n" +
            "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n" +
            "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n" +
            "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n" +
            "    <AllowHardTerminate>true</AllowHardTerminate>\r\n" +
            "    <StartWhenAvailable>true</StartWhenAvailable>\r\n" +
            "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n" +
            "    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n" +
            "    <Enabled>true</Enabled>\r\n" +
            "    <Hidden>false</Hidden>\r\n" +
            "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n" +
            "    <Priority>4</Priority>\r\n" +
            "  </Settings>\r\n" +
            $"  <Actions Context=\"Author\"><Exec><Command>{command}</Command><Arguments>--guardian</Arguments></Exec></Actions>\r\n" +
            "</Task>\r\n";

        string xmlPath = Path.Combine(Path.GetTempPath(), "guardianshield_task.xml");
        try
        {
            File.WriteAllText(xmlPath, xml, Encoding.Unicode);
            int code = RunProcess("schtasks.exe", $"/Create /TN \"{TaskName}\" /XML \"{xmlPath}\" /F", out string output);
            if (code != 0)
            {
                error = $"schtasks create failed: {output.Trim()}";
                return false;
            }
            return true;
        }
        finally
        {
            try { File.Delete(xmlPath); } catch (Exception) { }
        }
    }

    public static bool EnsureServiceRunning()
    {
        try
        {
            try
            {
                using var controller = new ServiceController(ServiceName);
                ServiceControllerStatus status = controller.Status;
                if (status == ServiceControllerStatus.Running || status == ServiceControllerStatus.StartPending)
                {
                    MarkAlive(RoleService);
                    return false;
                }

                try
                {
                    controller.Start();
                }
                catch (Exception)
                {
                    RunQuiet("sc.exe", $"config {ServiceName} start= auto");
                    controller.Start();
                }
            }
            catch (InvalidOperationException)
            {
                // Service was deleted: recreate it from the installed copy.
                string exe = ResolveExe();
                if (!File.Exists(exe) || !InstallService(exe, out _)) return false;
                RunQuiet("sc.exe", $"start {ServiceName}");
            }

            if (ConsumeWasAlive(RoleService))
            {
                LogTamper("GuardianShieldSvc was stopped or removed; it has been restarted.");
            }
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    public static bool EnsureWatchdogRunning()
    {
        if (IsRoleAlive(RoleWatchdog)) { MarkAlive(RoleWatchdog); return false; }
        if (!Throttle("watchdog", 10_000)) return false;

        try
        {
            string exe = ResolveExe();
            if (!File.Exists(exe)) return false;

            Process.Start(new ProcessStartInfo(exe, "--watchdog")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden,
                WorkingDirectory = Path.GetDirectoryName(exe) ?? Environment.SystemDirectory
            })?.Dispose();

            if (ConsumeWasAlive(RoleWatchdog))
            {
                LogTamper("Watchdog process was terminated; it has been restarted.");
            }
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    public static bool EnsureGuardianRunning()
    {
        if (IsRoleAlive(RoleGuardian)) { MarkAlive(RoleGuardian); return false; }
        if (!Throttle("guardian", 15_000)) return false;

        // Running the logon task starts the guardian inside the signed-in user's session.
        int code = RunQuiet("schtasks.exe", $"/Run /TN \"{TaskName}\"");
        if (code != 0) return false;

        if (ConsumeWasAlive(RoleGuardian))
        {
            LogTamper("Guardian process was terminated; it has been restarted.");
        }
        return true;
    }

    private static void MarkAlive(string role)
    {
        lock (RoleGate) WasAlive[role] = true;
    }

    /// <summary>True only if the role was previously seen alive, so boot-time starts are not logged as tampering.</summary>
    private static bool ConsumeWasAlive(string role)
    {
        lock (RoleGate)
        {
            if (WasAlive.TryGetValue(role, out bool was) && was)
            {
                WasAlive[role] = false;
                return true;
            }
            return false;
        }
    }

    // ------------------------------------------------------------------ Install / uninstall

    public sealed class InstallResult
    {
        public bool Success { get; set; }
        public List<string> Steps { get; } = new();
        public List<string> Errors { get; } = new();
    }

    public static InstallResult InstallAndLock()
    {
        var result = new InstallResult();

        try
        {
            string source = CurrentExePath;
            if (string.IsNullOrEmpty(source) || !File.Exists(source))
            {
                result.Errors.Add("Cannot locate the running executable.");
                return result;
            }

            Directory.CreateDirectory(InstallDirectory);
            string target = InstalledExePath;
            if (!string.Equals(Path.GetFullPath(source), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    File.Copy(source, target, true);
                    result.Steps.Add("Program copied to the install folder.");
                }
                catch (IOException) when (File.Exists(target))
                {
                    result.Steps.Add("Existing installed copy kept (it is in use).");
                }
            }

            HardeningResult hardening = NetworkAndPolicyHardener.ApplyAll();
            result.Steps.AddRange(hardening.Actions);
            result.Errors.AddRange(hardening.Errors);

            if (!InstallService(target, out string serviceError))
            {
                result.Errors.Add(serviceError);
                return result;
            }
            result.Steps.Add("Windows service GuardianShieldSvc installed (auto-start).");

            if (!InstallGuardianTask(target, out string taskError))
            {
                result.Errors.Add(taskError);
            }
            else
            {
                result.Steps.Add("Logon task installed for the guardian.");
            }

            TimeLockStore.Update(s =>
            {
                s.Locked = true;
                s.UninstallInProgress = false;
                s.InstalledExePath = target;
                s.StreakStartUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            });
            result.Steps.Add("Anti-tamper lock enabled.");

            RunQuiet("sc.exe", $"start {ServiceName}");
            EnsureWatchdogRunning();

            result.Success = true;
        }
        catch (Exception ex)
        {
            result.Errors.Add($"{ex.GetType().Name}: {ex.Message}");
        }

        return result;
    }

    public static void PerformUninstall()
    {
        TimeLockStore.Update(s =>
        {
            s.UninstallInProgress = true;
            s.Locked = false;
            s.PauseUntilMono = 0;
            s.LockoutUntilMono = 0;
            s.BrowserLockoutsUntilMono.Clear();
            s.Pending.Clear();
        });

        try { RunQuiet("schtasks.exe", $"/Delete /TN \"{TaskName}\" /F"); } catch (Exception) { }

        try
        {
            using var controller = new ServiceController(ServiceName);
            if (controller.Status != ServiceControllerStatus.Stopped)
            {
                controller.Stop();
                controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15));
            }
        }
        catch (Exception)
        {
            // Not installed or already stopped.
        }

        try { RunQuiet("sc.exe", $"delete {ServiceName}"); } catch (Exception) { }

        TerminateOtherInstances();

        NetworkAndPolicyHardener.RemoveAll();

        TimeLockStore.Update(s => s.UninstallInProgress = false);
    }

    private static void TerminateOtherInstances()
    {
        int currentPid = Environment.ProcessId;
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            Path.GetFileNameWithoutExtension(InstalledExeName)
        };

        try
        {
            names.Add(Process.GetCurrentProcess().ProcessName);
        }
        catch (Exception)
        {
            // Best effort.
        }

        foreach (string name in names)
        {
            if (string.IsNullOrWhiteSpace(name)) continue;
            try
            {
                foreach (Process proc in Process.GetProcessesByName(name))
                {
                    using (proc)
                    {
                        if (proc.Id == currentPid) continue;
                        try { proc.Kill(true); } catch (Exception) { }
                    }
                }
            }
            catch (Exception)
            {
                // Best effort.
            }
        }
    }

    // ------------------------------------------------------------------ Watchdog process

    public static int RunWatchdog()
    {
        if (!TryAcquireRole(RoleWatchdog)) return 0;

        while (true)
        {
            try
            {
                GuardianState state = TimeLockStore.Load();
                if (state.UninstallInProgress || !state.Locked) return 0;

                EnsureServiceRunning();
                EnsureGuardianRunning();
            }
            catch (Exception)
            {
                // Keep watching.
            }

            Thread.Sleep(2000);
        }
    }

    // ------------------------------------------------------------------ Tamper tools (guardian side)

    /// <summary>
    /// While locked: if Task Manager, Registry Editor, or the Services console (mmc.exe) is focused on something
    /// that names GuardianShield, close that tool and log the attempt.
    /// </summary>
    public static void GuardTamperTools()
    {
        GuardianState state = TimeLockStore.Load();
        if (!state.Locked || state.UninstallInProgress) return;

        IntPtr hwnd = NativeMethods.GetForegroundWindow();
        if (hwnd == IntPtr.Zero) return;

        NativeMethods.GetWindowThreadProcessId(hwnd, out uint pid);
        string processName;
        try
        {
            using var process = Process.GetProcessById((int)pid);
            processName = process.ProcessName;
        }
        catch (Exception)
        {
            return;
        }

        if (!TamperTools.Contains(processName)) return;

        string probe = NativeMethods.GetWindowTitle(hwnd);
        try
        {
            AutomationElement? focused = AutomationElement.FocusedElement;
            if (focused != null)
            {
                probe += " " + focused.Current.Name + " " + (UiaHelper.ReadText(focused) ?? string.Empty);
            }
        }
        catch (Exception)
        {
            // Focus moved; nothing to inspect.
        }

        if (probe.IndexOf("guardianshield", StringComparison.OrdinalIgnoreCase) < 0) return;

        try
        {
            using var process = Process.GetProcessById((int)pid);
            process.Kill(true);
        }
        catch (Exception)
        {
            // Already closed.
        }

        LogTamper($"{processName}.exe was closed because it was targeting GuardianShield.");
    }
}

/// <summary>Guardian-side background threads: clock sampling, peer restart, tamper-tool guard.</summary>
public sealed class GuardianDefense : IDisposable
{
    private readonly ManualResetEventSlim _stop = new(false);
    private Thread? _loopThread;
    private Thread? _toolThread;

    public void Start()
    {
        _loopThread = new Thread(LoopMain) { IsBackground = true, Name = "GuardianShield-Defense" };
        _loopThread.Start();

        _toolThread = new Thread(ToolMain) { IsBackground = true, Name = "GuardianShield-ToolGuard" };
        _toolThread.SetApartmentState(ApartmentState.MTA);
        _toolThread.Start();
    }

    private void LoopMain()
    {
        int round = 0;
        while (!_stop.Wait(3000))
        {
            try
            {
                round++;
                if (round % 5 == 1)
                {
                    TimeLockStore.Update(s => TimeLock.PruneExpired(s));
                }

                GuardianState state = TimeLockStore.Load();
                if (state.Locked && !state.UninstallInProgress)
                {
                    SelfDefense.EnsureServiceRunning();
                    SelfDefense.EnsureWatchdogRunning();
                }
            }
            catch (Exception)
            {
                // Keep the defense loop alive.
            }
        }
    }

    private void ToolMain()
    {
        while (!_stop.Wait(500))
        {
            try
            {
                SelfDefense.GuardTamperTools();
            }
            catch (Exception)
            {
                // Keep guarding.
            }
        }
    }

    public void Dispose()
    {
        _stop.Set();
    }
}

/// <summary>Runs inside GuardianShieldSvc (LocalSystem): clock sampling, peer restart, periodic re-hardening.</summary>
public sealed class GuardianBackgroundService : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        SelfDefense.TryAcquireRole(SelfDefense.RoleService);

        int round = 0;
        long lastHarden = 0;

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                round++;
                if (round % 5 == 1)
                {
                    TimeLockStore.Update(s => TimeLock.PruneExpired(s));
                }

                GuardianState state = TimeLockStore.Load();
                if (state.Locked && !state.UninstallInProgress)
                {
                    SelfDefense.EnsureWatchdogRunning();
                    SelfDefense.EnsureGuardianRunning();

                    long now = Environment.TickCount64;
                    if (lastHarden == 0 ? now > 15_000 : now - lastHarden > 10 * 60_000L)
                    {
                        lastHarden = now;
                        NetworkAndPolicyHardener.ApplyAll();
                    }
                }
            }
            catch (Exception)
            {
                // Never let the service loop die.
            }

            try
            {
                await Task.Delay(2000, stoppingToken);
            }
            catch (TaskCanceledException)
            {
                break;
            }
        }
    }
}
