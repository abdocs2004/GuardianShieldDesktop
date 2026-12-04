using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Automation;
using GuardianShieldDesktop.Core;
using GuardianShieldDesktop.Security;

namespace GuardianShieldDesktop.Engine;

public sealed class BrowserKillEventArgs : EventArgs
{
    public BrowserKillEventArgs(string browser, string source, int lockoutMinutes)
    {
        Browser = browser;
        Source = source;
        LockoutMinutes = lockoutMinutes;
    }

    public string Browser { get; }
    public string Source { get; }
    public int LockoutMinutes { get; }
}

/// <summary>
/// Watches ONLY supported browsers. When any other application is in the foreground nothing is inspected and the
/// rolling buffer is cleared. Detection runs two ways while a browser is focused:
///  A) a low-level keyboard hook feeding a rolling 48-character buffer, checked on every keystroke;
///  B) a UI Automation scan (focused element, address bar, window title) every 250 ms.
/// A match kills every process of that browser at once and starts an independent lockout for that browser only.
/// </summary>
public sealed class BrowserPreSearchMonitor : IDisposable
{
    public static readonly string[] BrowserProcessNames =
    {
        "chrome", "msedge", "brave", "firefox", "opera", "vivaldi", "thorium", "chromium"
    };

    private static readonly HashSet<string> BrowserSet = new(BrowserProcessNames, StringComparer.OrdinalIgnoreCase);

    private const int BufferLimit = 48;
    private const int ScanIntervalMs = 250;

    private readonly TextNormalizerAndMatcher _matcher;
    private readonly object _bufferLock = new();
    private readonly StringBuilder _buffer = new();
    private readonly ManualResetEventSlim _stop = new(false);
    private readonly object _foregroundLock = new();

    private NativeMethods.LowLevelKeyboardProc? _hookProc;
    private IntPtr _hook = IntPtr.Zero;
    private uint _hookThreadId;
    private Thread? _hookThread;
    private Thread? _scanThread;
    private readonly ManualResetEventSlim _hookReady = new(false);

    private readonly ConcurrentDictionary<string, int> _killingBrowsers = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _persistedBrowserLockoutsUntilTick = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _localBrowserLockoutsUntilTick = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _lastLockoutNoticeByBrowser = new(StringComparer.Ordinal);
    private long _pausedUntilTick;
    private long _lockoutMs = TimeLock.DefaultLockoutMinutes * 60_000L;

    private IntPtr _lastHwnd = IntPtr.Zero;
    private uint _cachedPid;
    private string _cachedName = string.Empty;
    private long _cachedTick;
    private int[]? _lastFocusedId;

    private readonly record struct ForegroundInfo(IntPtr Hwnd, uint Pid, uint ThreadId, string ProcessName, bool IsBrowser);

    public event EventHandler<BrowserKillEventArgs>? BrowserKilled;

    public BrowserPreSearchMonitor(TextNormalizerAndMatcher matcher)
    {
        _matcher = matcher;
    }

    public TextNormalizerAndMatcher Matcher => _matcher;
    public bool IsHookInstalled => _hook != IntPtr.Zero;
    public bool IsRunning => _scanThread is { IsAlive: true };

    public bool IsPaused => Environment.TickCount64 < Volatile.Read(ref _pausedUntilTick);

    private static string NormalizeBrowserName(string? browser) =>
        string.IsNullOrWhiteSpace(browser) ? string.Empty : browser.Trim().ToLowerInvariant();

    public TimeSpan LockoutRemaining(string? browser)
    {
        string key = NormalizeBrowserName(browser);
        if (key.Length == 0) return TimeSpan.Zero;

        _persistedBrowserLockoutsUntilTick.TryGetValue(key, out long persistedUntil);
        _localBrowserLockoutsUntilTick.TryGetValue(key, out long localUntil);
        long until = Math.Max(persistedUntil, localUntil);
        long remaining = until - Environment.TickCount64;
        return remaining > 0 ? TimeSpan.FromMilliseconds(remaining) : TimeSpan.Zero;
    }

    public IReadOnlyDictionary<string, TimeSpan> GetActiveBrowserLockouts()
    {
        long nowTick = Environment.TickCount64;
        var active = new Dictionary<string, TimeSpan>(StringComparer.Ordinal);

        foreach (string key in _persistedBrowserLockoutsUntilTick.Keys.Concat(_localBrowserLockoutsUntilTick.Keys).Distinct(StringComparer.Ordinal))
        {
            _persistedBrowserLockoutsUntilTick.TryGetValue(key, out long persistedUntil);
            _localBrowserLockoutsUntilTick.TryGetValue(key, out long localUntil);
            long remainingMs = Math.Max(persistedUntil, localUntil) - nowTick;
            if (remainingMs > 0)
            {
                active[key] = TimeSpan.FromMilliseconds(remainingMs);
            }
        }

        return active;
    }

    public TimeSpan LockoutRemaining()
    {
        TimeSpan maxRemaining = TimeSpan.Zero;
        foreach (var (_, remaining) in GetActiveBrowserLockouts())
        {
            if (remaining > maxRemaining) maxRemaining = remaining;
        }
        return maxRemaining;
    }

    private bool IsBrowserLockedOut(string? browser) => LockoutRemaining(browser) > TimeSpan.Zero;

    // ------------------------------------------------------------------ Start / Stop

    public void Start()
    {
        if (_hookThread != null) return;

        RefreshState();

        _hookThread = new Thread(HookThreadMain)
        {
            IsBackground = true,
            Name = "GuardianShield-KeyboardHook"
        };
        _hookThread.SetApartmentState(ApartmentState.STA);
        _hookThread.Start();
        _hookReady.Wait(3000);

        _scanThread = new Thread(ScanLoop)
        {
            IsBackground = true,
            Name = "GuardianShield-UiaScanner"
        };
        _scanThread.SetApartmentState(ApartmentState.MTA);
        _scanThread.Start();
    }

    public void Dispose()
    {
        _stop.Set();
        if (_hookThreadId != 0)
        {
            NativeMethods.PostThreadMessage(_hookThreadId, NativeMethods.WM_QUIT, UIntPtr.Zero, IntPtr.Zero);
        }
        _hookThread?.Join(1500);
        _scanThread?.Join(1500);
    }

    // ------------------------------------------------------------------ Keyboard hook (A)

    private void HookThreadMain()
    {
        _hookThreadId = NativeMethods.GetCurrentThreadId();
        _hookProc = HookCallback;
        _hook = NativeMethods.SetWindowsHookEx(
            NativeMethods.WH_KEYBOARD_LL, _hookProc, NativeMethods.GetModuleHandle(null), 0);
        _hookReady.Set();

        if (_hook == IntPtr.Zero) return;

        while (NativeMethods.GetMessage(out var message, IntPtr.Zero, 0, 0) > 0)
        {
            NativeMethods.TranslateMessage(ref message);
            NativeMethods.DispatchMessage(ref message);
        }

        NativeMethods.UnhookWindowsHookEx(_hook);
        _hook = IntPtr.Zero;
    }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        if (nCode >= 0)
        {
            int message = wParam.ToInt32();
            if (message == NativeMethods.WM_KEYDOWN || message == NativeMethods.WM_SYSKEYDOWN)
            {
                try
                {
                    var keyInfo = Marshal.PtrToStructure<NativeMethods.KBDLLHOOKSTRUCT>(lParam);
                    if (HandleKeyDown(keyInfo)) return (IntPtr)1;
                }
                catch (Exception)
                {
                    // A hook callback must never throw.
                }
            }
        }

        return NativeMethods.CallNextHookEx(_hook, nCode, wParam, lParam);
    }

    private bool HandleKeyDown(NativeMethods.KBDLLHOOKSTRUCT key)
    {
        if (IsPaused) return false;

        ForegroundInfo fg = GetForeground();
        if (!fg.IsBrowser)
        {
            ClearBuffer();
            return false;
        }

        if (fg.Hwnd != _lastHwnd)
        {
            _lastHwnd = fg.Hwnd;
            ClearBuffer();
        }

        if (IsBrowserLockedOut(fg.ProcessName)) return false;

        int vk = (int)key.vkCode;
        bool ctrl = (NativeMethods.GetKeyState(0x11) & 0x8000) != 0;
        bool alt = (NativeMethods.GetKeyState(0x12) & 0x8000) != 0;
        bool altGr = ctrl && alt;

        if ((ctrl || alt) && !altGr)
        {
            // Shortcuts (Ctrl+V paste etc.) are covered by the UI Automation scan.
            if (vk == 0x08 && ctrl) DeleteLastWord();
            return false;
        }

        switch (vk)
        {
            case 0x0D: // Enter
            case 0x09: // Tab
            {
                bool hit = CheckBuffer(true, fg);
                ClearBuffer();
                return hit;
            }
            case 0x1B: // Escape
            case 0x21: // Page up
            case 0x22: // Page down
            case 0x23: // End
            case 0x24: // Home
            case 0x25: // Left
            case 0x26: // Up
            case 0x27: // Right
            case 0x28: // Down
            case 0x2D: // Insert
            case 0x2E: // Delete
                ClearBuffer();
                return false;
            case 0x08: // Backspace
                Backspace();
                return false;
            case 0x10: case 0x11: case 0x12: case 0x14:
            case 0x5B: case 0x5C: case 0x90: case 0x91:
            case 0xA0: case 0xA1: case 0xA2: case 0xA3: case 0xA4: case 0xA5:
                return false;
        }

        string typed = TranslateKey((uint)vk, key.scanCode, altGr, fg.ThreadId);
        if (typed.Length == 0) return false;

        AppendToBuffer(typed);
        return CheckBuffer(false, fg);
    }

    private static string TranslateKey(uint vk, uint scanCode, bool altGr, uint threadId)
    {
        var state = new byte[256];
        NativeMethods.GetKeyboardState(state);

        if ((NativeMethods.GetKeyState(0x10) & 0x8000) != 0)
        {
            state[0x10] = 0x80;
            state[0xA0] = 0x80;
        }
        if ((NativeMethods.GetKeyState(0x14) & 0x0001) != 0)
        {
            state[0x14] = 0x01;
        }
        if (altGr)
        {
            state[0x11] = 0x80;
            state[0x12] = 0x80;
            state[0xA2] = 0x80;
            state[0xA5] = 0x80;
        }

        IntPtr layout = NativeMethods.GetKeyboardLayout(threadId);
        var sb = new StringBuilder(8);
        int count = NativeMethods.ToUnicodeEx(vk, scanCode, state, sb, sb.Capacity, 0x4, layout);
        return count > 0 ? sb.ToString(0, Math.Min(count, sb.Length)) : string.Empty;
    }

    private bool CheckBuffer(bool complete, ForegroundInfo fg)
    {
        string snapshot;
        lock (_bufferLock)
        {
            snapshot = _buffer.ToString();
        }

        if (snapshot.Length == 0) return false;
        if (!_matcher.TryMatch(snapshot, complete, out _)) return false;

        TriggerKill(fg.ProcessName, "Keyboard");
        return true;
    }

    private void AppendToBuffer(string typed)
    {
        lock (_bufferLock)
        {
            foreach (char c in typed)
            {
                if (!char.IsControl(c)) _buffer.Append(c);
            }
            if (_buffer.Length > BufferLimit)
            {
                _buffer.Remove(0, _buffer.Length - BufferLimit);
            }
        }
    }

    private void Backspace()
    {
        lock (_bufferLock)
        {
            if (_buffer.Length > 0) _buffer.Length--;
        }
    }

    private void DeleteLastWord()
    {
        lock (_bufferLock)
        {
            while (_buffer.Length > 0 && _buffer[_buffer.Length - 1] == ' ') _buffer.Length--;
            while (_buffer.Length > 0 && _buffer[_buffer.Length - 1] != ' ') _buffer.Length--;
        }
    }

    private void ClearBuffer()
    {
        lock (_bufferLock)
        {
            _buffer.Clear();
        }
    }

    // ------------------------------------------------------------------ Foreground tracking

    private ForegroundInfo GetForeground()
    {
        IntPtr hwnd = NativeMethods.GetForegroundWindow();
        if (hwnd == IntPtr.Zero) return default;

        uint threadId = NativeMethods.GetWindowThreadProcessId(hwnd, out uint pid);
        string name;
        lock (_foregroundLock)
        {
            if (pid == _cachedPid && Environment.TickCount64 - _cachedTick < 2000)
            {
                name = _cachedName;
            }
            else
            {
                name = ResolveProcessName(pid);
                _cachedPid = pid;
                _cachedName = name;
                _cachedTick = Environment.TickCount64;
            }
        }

        return new ForegroundInfo(hwnd, pid, threadId, name, BrowserSet.Contains(name));
    }

    private static string ResolveProcessName(uint pid)
    {
        try
        {
            using var process = Process.GetProcessById((int)pid);
            return process.ProcessName.ToLowerInvariant();
        }
        catch (Exception)
        {
            return string.Empty;
        }
    }

    // ------------------------------------------------------------------ UI Automation scan (B)

    private void RefreshState()
    {
        GuardianState state = TimeLockStore.Load();
        long nowMono = TimeLock.NowMono(state);
        long tick = Environment.TickCount64;

        Volatile.Write(ref _pausedUntilTick, tick + (state.PauseUntilMono - nowMono));
        Volatile.Write(ref _lockoutMs, Math.Clamp(state.LockoutMinutes, TimeLock.MinLockoutMinutes, TimeLock.MaxLockoutMinutes) * 60_000L);

        var activeKeys = new HashSet<string>(StringComparer.Ordinal);
        if (state.BrowserLockoutsUntilMono != null)
        {
            foreach (var (rawBrowser, untilMono) in state.BrowserLockoutsUntilMono)
            {
                string browser = NormalizeBrowserName(rawBrowser);
                if (browser.Length == 0 || untilMono <= nowMono) continue;

                long untilTick = tick + (untilMono - nowMono);
                _persistedBrowserLockoutsUntilTick[browser] = untilTick;
                activeKeys.Add(browser);
            }
        }

        foreach (string key in _persistedBrowserLockoutsUntilTick.Keys)
        {
            if (!activeKeys.Contains(key))
            {
                _persistedBrowserLockoutsUntilTick.TryRemove(key, out _);
            }
        }

        foreach (var (key, untilTick) in _localBrowserLockoutsUntilTick)
        {
            if (untilTick <= tick)
            {
                _localBrowserLockoutsUntilTick.TryRemove(key, out _);
            }
        }
    }

    private void ScanLoop()
    {
        int tick = 0;
        while (!_stop.Wait(ScanIntervalMs))
        {
            try
            {
                tick++;
                RefreshState();

                if (IsPaused)
                {
                    ClearBuffer();
                    continue;
                }

                ForegroundInfo fg = GetForeground();

                if (fg.IsBrowser && IsBrowserLockedOut(fg.ProcessName))
                {
                    ClearBuffer();
                    _lastFocusedId = null;
                    EnforceLockout(fg.ProcessName);
                    continue;
                }

                if (tick % 2 == 0)
                {
                    EnforceLockout();
                }

                if (!fg.IsBrowser)
                {
                    ClearBuffer();
                    _lastFocusedId = null;
                    continue;
                }

                ScanBrowserWindow(fg, tick);
            }
            catch (Exception)
            {
                // Keep scanning; UI Automation can throw whenever a window closes mid-query.
            }
        }
    }

    private void ScanBrowserWindow(ForegroundInfo fg, int tick)
    {
        // Window title (page titles, search result titles) - a finished string.
        string title = NativeMethods.GetWindowTitle(fg.Hwnd);
        if (title.Length > 0 && _matcher.TryMatch(title, true, out _))
        {
            TriggerKill(fg.ProcessName, "WindowTitle");
            return;
        }

        AutomationElement? focused = null;
        try
        {
            focused = AutomationElement.FocusedElement;
        }
        catch (Exception)
        {
            focused = null;
        }

        if (focused != null)
        {
            try
            {
                int[] runtimeId = focused.GetRuntimeId();
                if (_lastFocusedId == null || !_lastFocusedId.SequenceEqual(runtimeId))
                {
                    _lastFocusedId = runtimeId;
                    ClearBuffer();
                }

                ControlType type = focused.Current.ControlType;
                string? text = null;
                bool complete = false;

                if (type == ControlType.Edit || type == ControlType.ComboBox)
                {
                    text = UiaHelper.ReadText(focused);
                }
                else if (type == ControlType.Document)
                {
                    text = UiaHelper.ReadText(focused);
                    complete = true;
                }
                else if (type == ControlType.ListItem || type == ControlType.MenuItem || type == ControlType.DataItem)
                {
                    text = focused.Current.Name;
                    complete = true;
                }

                if (!string.IsNullOrEmpty(text) && _matcher.TryMatch(text, complete, out _))
                {
                    TriggerKill(fg.ProcessName, "FocusedElement");
                    return;
                }
            }
            catch (Exception)
            {
                // Element went away; try again next tick.
            }
        }

        // Address bar inspector (about once per second): first Edit control in the browser window.
        if (tick % 4 == 0)
        {
            try
            {
                AutomationElement root = AutomationElement.FromHandle(fg.Hwnd);
                AutomationElement? bar = root.FindFirst(
                    TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit));

                if (bar != null)
                {
                    string? url = UiaHelper.ReadText(bar);
                    if (!string.IsNullOrEmpty(url))
                    {
                        bool beingEdited = focused != null && Automation.Compare(bar, focused);
                        if (_matcher.TryMatch(url, !beingEdited, out _))
                        {
                            TriggerKill(fg.ProcessName, "AddressBar");
                        }
                    }
                }
            }
            catch (Exception)
            {
                // Browser window closed or not accessible yet.
            }
        }
    }

    // ------------------------------------------------------------------ Kill + lockout

    private void TriggerKill(string browser, string source)
    {
        string normalized = NormalizeBrowserName(browser);
        if (normalized.Length == 0) return;
        if (IsBrowserLockedOut(normalized)) return;
        if (!_killingBrowsers.TryAdd(normalized, 1)) return;

        long lockoutMs = Math.Max(TimeLock.MinLockoutMinutes * 60_000L, Volatile.Read(ref _lockoutMs));
        _localBrowserLockoutsUntilTick[normalized] = Environment.TickCount64 + lockoutMs;

        var worker = new Thread(() =>
        {
            try
            {
                KillProcesses(new[] { normalized });
                ClearBuffer();

                int lockoutMinutes = (int)(lockoutMs / 60_000L);
                try
                {
                    TimeLockStore.Update(s =>
                    {
                        long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                        long browserLockoutMs = Math.Clamp(s.LockoutMinutes, TimeLock.MinLockoutMinutes, TimeLock.MaxLockoutMinutes) * 60_000L;
                        s.BrowserLockoutsUntilMono[normalized] = s.MonotonicMs + browserLockoutMs;
                        s.LastIncidentUnixMs = now;
                        s.StreakStartUnixMs = now;
                        s.IncidentCount++;
                    });
                }
                catch (Exception)
                {
                    // The in-memory lockout is already active even if persistence fails.
                }

                BrowserKilled?.Invoke(this, new BrowserKillEventArgs(normalized, source, lockoutMinutes));
            }
            finally
            {
                Thread.Sleep(750);
                _killingBrowsers.TryRemove(normalized, out _);
            }
        })
        {
            IsBackground = true,
            Priority = ThreadPriority.Highest,
            Name = $"GuardianShield-Kill-{normalized}"
        };
        worker.Start();
    }

    private void EnforceLockout(string? priorityBrowser = null)
    {
        var active = GetActiveBrowserLockouts();
        if (active.Count == 0) return;

        string priority = NormalizeBrowserName(priorityBrowser);
        if (priority.Length > 0 && active.TryGetValue(priority, out TimeSpan priorityRemaining))
        {
            EnforceSingleBrowser(priority, priorityRemaining);
        }

        foreach (var (browser, remaining) in active)
        {
            if (string.Equals(browser, priority, StringComparison.Ordinal)) continue;
            EnforceSingleBrowser(browser, remaining);
        }
    }

    private void EnforceSingleBrowser(string browser, TimeSpan remaining)
    {
        int killed = KillProcesses(new[] { browser });
        if (killed > 0)
        {
            long nowTick = Environment.TickCount64;
            long lastNotice = _lastLockoutNoticeByBrowser.GetOrAdd(browser, 0);
            if (nowTick - lastNotice > 15_000)
            {
                _lastLockoutNoticeByBrowser[browser] = nowTick;
                BrowserKilled?.Invoke(this, new BrowserKillEventArgs(browser, "Lockout", (int)Math.Ceiling(remaining.TotalMinutes)));
            }
        }
    }

    private static int KillProcesses(IEnumerable<string> names)
    {
        int killed = 0;
        foreach (string name in names)
        {
            Process[] processes;
            try
            {
                processes = Process.GetProcessesByName(name);
            }
            catch (Exception)
            {
                continue;
            }

            foreach (Process process in processes)
            {
                try
                {
                    process.Kill(true);
                    killed++;
                }
                catch (Exception)
                {
                    // Already exited or access denied.
                }
                finally
                {
                    process.Dispose();
                }
            }
        }
        return killed;
    }
}
