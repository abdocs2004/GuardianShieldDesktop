using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using GuardianShieldDesktop.Core;
using GuardianShieldDesktop.Engine;
using GuardianShieldDesktop.Security;

namespace GuardianShieldDesktop.UI;

public sealed class PendingRow : INotifyPropertyChanged
{
    private string _title = string.Empty;
    private string _status = string.Empty;
    private string _applyLabel = string.Empty;
    private string _cancelLabel = string.Empty;
    private bool _canApply;

    public PendingRow(string id)
    {
        Id = id;
    }

    public string Id { get; }

    public string Title { get => _title; set => Set(ref _title, value, nameof(Title)); }
    public string Status { get => _status; set => Set(ref _status, value, nameof(Status)); }
    public string ApplyLabel { get => _applyLabel; set => Set(ref _applyLabel, value, nameof(ApplyLabel)); }
    public string CancelLabel { get => _cancelLabel; set => Set(ref _cancelLabel, value, nameof(CancelLabel)); }
    public bool CanApply { get => _canApply; set => Set(ref _canApply, value, nameof(CanApply)); }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void Set<T>(ref T field, T value, string name)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}

public partial class MainWindow : Window
{
    private sealed class StatusSnapshot
    {
        public HardeningStatus Hardening { get; init; } = new(false, false, false);
        public bool ServiceExists { get; init; }
        public bool ServiceRunning { get; init; }
        public bool WatchdogAlive { get; init; }
    }

    private static readonly Brush GoodBrush = Freeze(new SolidColorBrush(Color.FromRgb(0x4C, 0xAF, 0x50)));
    private static readonly Brush WarnBrush = Freeze(new SolidColorBrush(Color.FromRgb(0xFF, 0xB3, 0x00)));
    private static readonly Brush BadBrush = Freeze(new SolidColorBrush(Color.FromRgb(0xEF, 0x53, 0x50)));

    private readonly BrowserPreSearchMonitor _monitor;
    private readonly ObservableCollection<PendingRow> _pending = new();
    private readonly ObservableCollection<string> _keywords = new();
    private readonly DispatcherTimer _timer;
    private volatile StatusSnapshot _snapshot = new();
    private long _lastSnapshotTick;
    private int _snapshotRunning;
    private bool _allowClose;
    private bool _installing;
    private int _lastSyncedLockoutMinutes = -1;

    public event Action? HiddenToTray;
    public event Action<bool>? LanguageChanged;

    public MainWindow(BrowserPreSearchMonitor monitor)
    {
        InitializeComponent();
        _monitor = monitor;

        PendingList.ItemsSource = _pending;
        KeywordsList.ItemsSource = _keywords;

        Localizer.Arabic = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "ar";
        ApplyLanguage();

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => RefreshView();
        _timer.Start();

        RefreshView();
    }

    private static Brush Freeze(SolidColorBrush brush)
    {
        brush.Freeze();
        return brush;
    }

    // ------------------------------------------------------------------ Window lifecycle

    public void ShowFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        Topmost = true;
        Topmost = false;
        RefreshView();
    }

    public void ForceClose()
    {
        _allowClose = true;
        Close();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowClose)
        {
            e.Cancel = true;
            Hide();
            HiddenToTray?.Invoke();
            return;
        }

        base.OnClosing(e);
    }

    // ------------------------------------------------------------------ Language

    private void OnLangClick(object sender, RoutedEventArgs e)
    {
        Localizer.Arabic = !Localizer.Arabic;
        ApplyLanguage();
        LanguageChanged?.Invoke(Localizer.Arabic);
        RefreshView();
    }

    private void ApplyLanguage()
    {
        FlowDirection = Localizer.Arabic ? FlowDirection.RightToLeft : FlowDirection.LeftToRight;
        FontFamily = new FontFamily(Localizer.Arabic ? "Segoe UI, Tahoma" : "Segoe UI");

        LangButton.Content = Localizer.T("lang_button");
        SubtitleText.Text = Localizer.T("subtitle");
        StatusHeaderText.Text = Localizer.T("status_header");
        ShieldLabel.Text = Localizer.T("shield");
        DnsLabel.Text = Localizer.T("dns");
        WatchdogLabel.Text = Localizer.T("watchdog");
        StreakLabel.Text = Localizer.T("streak");
        KeywordHeaderText.Text = Localizer.T("kw_header");
        AddKeywordButton.Content = Localizer.T("kw_add");
        KeywordHintText.Text = Localizer.T("kw_hint");
        TimeLockHeaderText.Text = Localizer.T("tl_header");
        PauseButton.Content = Localizer.T("tl_pause");
        UninstallButton.Content = Localizer.T("tl_uninstall");
        ActionsHintText.Text = Localizer.T("tl_actions_hint");
        LockoutLabel.Text = Localizer.T("tl_lockout_label");
        LockoutSetButton.Content = Localizer.T("tl_lockout_set");
        LockoutHintText.Text = Localizer.T("tl_lockout_hint");
        Preset5Button.Content = Localizer.F("tl_lockout_preset", 5);
        Preset10Button.Content = Localizer.F("tl_lockout_preset", 10);
        Preset15Button.Content = Localizer.F("tl_lockout_preset", 15);
        Preset30Button.Content = Localizer.F("tl_lockout_preset", 30);
        Preset60Button.Content = Localizer.F("tl_lockout_preset", 60);
        NoPendingText.Text = Localizer.T("tl_none");
        TamperHeaderText.Text = Localizer.T("tamper_header");

        _pending.Clear();
        if (!_installing) InstallButton.Content = Localizer.T("install");
    }

    // ------------------------------------------------------------------ Refresh

    private void RefreshView()
    {
        GuardianState state = TimeLockStore.Load();
        long now = TimeLock.NowMono(state);

        RefreshSnapshotAsync();
        StatusSnapshot snap = _snapshot;

        // Browser shield
        var activeLockouts = _monitor.GetActiveBrowserLockouts();
        if (!_monitor.IsHookInstalled)
        {
            SetStatus(ShieldValue, Localizer.T("v_hookfail"), BadBrush);
        }
        else if (_monitor.IsPaused || state.PauseUntilMono > now)
        {
            SetStatus(ShieldValue, Localizer.T("v_paused"), WarnBrush);
        }
        else if (activeLockouts.Count > 0)
        {
            string summary = string.Join(", ", activeLockouts
                .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                .Select(kv => $"{kv.Key} ({FormatSpan(kv.Value)})"));
            SetStatus(ShieldValue, Localizer.F("v_lockedout", summary), WarnBrush);
        }
        else
        {
            SetStatus(ShieldValue, Localizer.T("v_active"), GoodBrush);
        }

        // DNS / SafeSearch lock
        if (snap.Hardening.AllLocked) SetStatus(DnsValue, Localizer.T("v_ok"), GoodBrush);
        else if (snap.Hardening.AnyLocked) SetStatus(DnsValue, Localizer.T("v_partial"), WarnBrush);
        else SetStatus(DnsValue, Localizer.T("v_off"), BadBrush);

        // Watchdog
        if (snap.ServiceRunning && snap.WatchdogAlive) SetStatus(WatchdogValue, Localizer.T("v_wd_ok"), GoodBrush);
        else if (snap.ServiceExists || snap.WatchdogAlive) SetStatus(WatchdogValue, Localizer.T("v_wd_partial"), WarnBrush);
        else SetStatus(WatchdogValue, Localizer.T("v_wd_off"), BadBrush);

        // Streak (display only; uses the wall clock)
        long streakStart = state.StreakStartUnixMs > 0 ? state.StreakStartUnixMs : DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        double days = Math.Max(0, (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - streakStart) / 86_400_000d);
        StreakValue.Text = Localizer.F("v_days", (int)Math.Floor(days));
        StreakValue.Foreground = GoodBrush;

        // Install button
        if (state.Locked && !_installing)
        {
            InstallButton.Content = Localizer.T("install_locked");
            InstallButton.IsEnabled = false;
        }
        else if (!_installing)
        {
            InstallButton.Content = Localizer.T("install");
            InstallButton.IsEnabled = true;
        }

        int lockoutMinutes = Math.Clamp(state.LockoutMinutes, TimeLock.MinLockoutMinutes, TimeLock.MaxLockoutMinutes);
        if (!LockoutBox.IsKeyboardFocusWithin && lockoutMinutes != _lastSyncedLockoutMinutes)
        {
            LockoutBox.Text = lockoutMinutes.ToString();
            _lastSyncedLockoutMinutes = lockoutMinutes;
        }

        SyncKeywords(state.CustomKeywords);
        SyncPending(TimeLock.ListPending());

        TamperLogText.Text = state.TamperEvents.Count == 0
            ? Localizer.T("tamper_none")
            : string.Join(Environment.NewLine, Enumerable.Reverse(state.TamperEvents).Take(12));
    }

    private void RefreshSnapshotAsync()
    {
        long tick = Environment.TickCount64;
        if (tick - _lastSnapshotTick < 5000) return;
        if (System.Threading.Interlocked.CompareExchange(ref _snapshotRunning, 1, 0) != 0) return;
        _lastSnapshotTick = tick;

        Task.Run(() =>
        {
            try
            {
                _snapshot = new StatusSnapshot
                {
                    Hardening = NetworkAndPolicyHardener.GetStatus(),
                    ServiceExists = SelfDefense.ServiceExists(),
                    ServiceRunning = SelfDefense.ServiceRunning(),
                    WatchdogAlive = SelfDefense.IsRoleAlive(SelfDefense.RoleWatchdog)
                };
            }
            catch (Exception)
            {
                // Keep the previous snapshot.
            }
            finally
            {
                System.Threading.Volatile.Write(ref _snapshotRunning, 0);
            }
        });
    }

    private static void SetStatus(TextBlock block, string text, Brush brush)
    {
        block.Text = text;
        block.Foreground = brush;
    }

    private static string FormatSpan(TimeSpan span)
    {
        if (span < TimeSpan.Zero) span = TimeSpan.Zero;
        return $"{(int)span.TotalHours:00}:{span.Minutes:00}:{span.Seconds:00}";
    }

    private void SyncKeywords(List<string> source)
    {
        if (_keywords.SequenceEqual(source)) return;
        _keywords.Clear();
        foreach (string keyword in source) _keywords.Add(keyword);
    }

    private void SyncPending(List<PendingView> views)
    {
        NoPendingText.Visibility = views.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        var ids = views.Select(v => v.Id).ToList();
        for (int i = _pending.Count - 1; i >= 0; i--)
        {
            if (!ids.Contains(_pending[i].Id)) _pending.RemoveAt(i);
        }

        foreach (PendingView view in views)
        {
            PendingRow? row = _pending.FirstOrDefault(r => r.Id == view.Id);
            if (row == null)
            {
                row = new PendingRow(view.Id);
                _pending.Add(row);
            }

            row.Title = DescribeAction(view);
            row.ApplyLabel = Localizer.T("apply");
            row.CancelLabel = Localizer.T("cancel");
            row.CanApply = view.State == PendingState.Ready;
            row.Status = view.State switch
            {
                PendingState.Waiting => Localizer.F("st_waiting", FormatSpan(TimeSpan.FromMilliseconds(view.MsUntilUnlock))),
                PendingState.Ready => Localizer.F("st_ready", FormatSpan(TimeSpan.FromMilliseconds(view.MsUntilExpiry))),
                _ => Localizer.T("st_expired")
            };
        }
    }

    private static string DescribeAction(PendingView view)
    {
        return view.Action switch
        {
            WeakeningAction.RemoveKeyword => Localizer.F("act_remove", view.Payload),
            WeakeningAction.PauseProtection => Localizer.F("act_pause", string.IsNullOrEmpty(view.Payload) ? TimeLock.DefaultPauseMinutes.ToString() : view.Payload),
            WeakeningAction.SetLockoutMinutes => Localizer.F("act_lockout", view.Payload),
            WeakeningAction.Uninstall => Localizer.T("act_uninstall"),
            _ => view.Action.ToString()
        };
    }

    // ------------------------------------------------------------------ Actions

    private async void OnInstallClick(object sender, RoutedEventArgs e)
    {
        var answer = MessageBox.Show(this, Localizer.T("install_confirm"), "GuardianShield",
            MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;

        _installing = true;
        InstallButton.IsEnabled = false;
        InstallButton.Content = Localizer.T("install_busy");

        SelfDefense.InstallResult result = await Task.Run(SelfDefense.InstallAndLock);

        _installing = false;
        var log = new StringBuilder();
        log.AppendLine(result.Success && result.Errors.Count == 0
            ? Localizer.T("install_done")
            : Localizer.T("install_failed"));
        foreach (string step in result.Steps) log.AppendLine("  + " + step);
        foreach (string error in result.Errors) log.AppendLine("  ! " + error);
        InstallLogText.Text = log.ToString().TrimEnd();

        _lastSnapshotTick = 0;
        RefreshView();
    }

    private void OnKeywordBoxKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            OnAddKeywordClick(sender, e);
            e.Handled = true;
        }
    }

    private void OnAddKeywordClick(object sender, RoutedEventArgs e)
    {
        string text = KeywordBox.Text.Trim();
        if (text.Length == 0) return;

        if (TimeLock.AddKeyword(text, _monitor.Matcher))
        {
            KeywordBox.Clear();
            RefreshView();
        }
        else
        {
            MessageBox.Show(this, Localizer.T("msg_invalid"), "GuardianShield", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void OnRemoveKeywordClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string keyword })
        {
            ReportOutcome(TimeLock.Request(WeakeningAction.RemoveKeyword, keyword, _monitor.Matcher));
        }
    }

    private void OnPauseClick(object sender, RoutedEventArgs e)
    {
        ReportOutcome(TimeLock.Request(WeakeningAction.PauseProtection, TimeLock.DefaultPauseMinutes.ToString(), _monitor.Matcher));
    }

    private void OnLockoutBoxKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            OnSetLockoutClick(sender, e);
            e.Handled = true;
        }
    }

    private void OnLockoutPresetClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string raw } && int.TryParse(raw, out int minutes))
        {
            LockoutBox.Text = minutes.ToString();
            LockoutBox.Focus();
            LockoutBox.CaretIndex = LockoutBox.Text.Length;
        }
    }

    private void OnSetLockoutClick(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(LockoutBox.Text.Trim(), out int minutes) ||
            minutes < TimeLock.MinLockoutMinutes ||
            minutes > TimeLock.MaxLockoutMinutes)
        {
            MessageBox.Show(
                this,
                Localizer.F("msg_invalid_lockout", TimeLock.MinLockoutMinutes, TimeLock.MaxLockoutMinutes),
                "GuardianShield",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            _lastSyncedLockoutMinutes = -1;
            RefreshView();
            return;
        }

        _lastSyncedLockoutMinutes = -1;
        LockoutSetButton.Focus();
        ReportOutcome(TimeLock.SetLockoutMinutes(minutes, _monitor.Matcher));
    }

    private async void OnUninstallClick(object sender, RoutedEventArgs e)
    {
        var answer = MessageBox.Show(this, Localizer.T("uninstall_confirm"), "GuardianShield",
            MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.Yes) return;

        UninstallButton.IsEnabled = false;
        UninstallButton.Content = Localizer.T("uninstall_busy");

        await Task.Run(() => TimeLock.Request(WeakeningAction.Uninstall, string.Empty, _monitor.Matcher));

        MessageBox.Show(this, Localizer.T("uninstall_done"), "GuardianShield",
            MessageBoxButton.OK, MessageBoxImage.Information);

        ForceClose();
        Application.Current.Shutdown();
    }

    private async void OnApplyPendingClick(object sender, RoutedEventArgs e)
    {
        if (sender is not FrameworkElement { Tag: string id }) return;

        bool applied = await Task.Run(() => TimeLock.ApplyMatured(id, _monitor.Matcher));
        MessageBox.Show(this, Localizer.T(applied ? "msg_applied" : "msg_not_ready"), "GuardianShield",
            MessageBoxButton.OK, MessageBoxImage.Information);

        _lastSnapshotTick = 0;
        RefreshView();
    }

    private void OnCancelPendingClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string id })
        {
            TimeLock.Cancel(id);
            RefreshView();
        }
    }

    private void ReportOutcome(RequestOutcome outcome)
    {
        string key = outcome switch
        {
            RequestOutcome.AppliedImmediately => "msg_applied",
            RequestOutcome.RequestCreated => "msg_created",
            RequestOutcome.AlreadyPending => "msg_already",
            _ => "msg_invalid"
        };

        MessageBox.Show(this, Localizer.T(key), "GuardianShield", MessageBoxButton.OK, MessageBoxImage.Information);
        RefreshView();
    }
}
