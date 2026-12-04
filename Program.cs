using System;
using System.IO;
using System.Text;
using System.Threading;
using GuardianShieldDesktop.Core;
using GuardianShieldDesktop.Engine;
using GuardianShieldDesktop.Security;
using GuardianShieldDesktop.UI;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace GuardianShieldDesktop;

internal static class Program
{
    /// <summary>
    /// Modes (same executable):
    ///   --service   Windows service GuardianShieldSvc (LocalSystem)
    ///   --watchdog  headless watchdog process
    ///   --guardian  window + tray + browser engine, starts hidden in the tray (used by the logon task)
    ///   (no args)   same as --guardian but shows the window
    /// </summary>
    [STAThread]
    private static int Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0].Trim().ToLowerInvariant() : string.Empty;

        switch (mode)
        {
            case "--service":
                return RunService(args);
            case "--watchdog":
                return RunWatchdog();
            case "--guardian":
                return RunGuardian(true);
            default:
                return RunGuardian(false);
        }
    }

    private static int RunService(string[] args)
    {
        string? exeDirectory = Path.GetDirectoryName(Environment.ProcessPath);
        if (!string.IsNullOrEmpty(exeDirectory))
        {
            Directory.SetCurrentDirectory(exeDirectory);
        }

        Host.CreateDefaultBuilder(args)
            .UseWindowsService(options => options.ServiceName = SelfDefense.ServiceName)
            .ConfigureServices(services => services.AddHostedService<GuardianBackgroundService>())
            .Build()
            .Run();

        return 0;
    }

    private static int RunWatchdog()
    {
        if (!SelfDefense.IsAdministrator()) return 1;
        return SelfDefense.RunWatchdog();
    }

    private static int RunGuardian(bool startHidden)
    {
        if (!SelfDefense.IsAdministrator())
        {
            System.Windows.MessageBox.Show(
                "GuardianShield Desktop must run as Administrator.\nيجب تشغيل GuardianShield كمسؤول.",
                "GuardianShield", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Error);
            return 1;
        }

        if (!SelfDefense.TryAcquireRole(SelfDefense.RoleGuardian))
        {
            SelfDefense.SignalShowWindow();
            return 0;
        }

        var app = new System.Windows.Application
        {
            ShutdownMode = System.Windows.ShutdownMode.OnExplicitShutdown
        };

        TimeLockStore.Update(_ => { });
        GuardianState initial = TimeLockStore.Load(true);

        var matcher = TextNormalizerAndMatcher.LoadFromEmbeddedResource(initial.CustomKeywords);
        using var monitor = new BrowserPreSearchMonitor(matcher);
        monitor.Start();

        using var defense = new GuardianDefense();
        defense.Start();

        var window = new MainWindow(monitor);

        TrayIconController? tray = null;
        tray = new TrayIconController(
            showWindow: window.ShowFromTray,
            requestExit: () =>
            {
                if (TimeLockStore.Load(true).Locked)
                {
                    tray?.ShowBalloon(Localizer.T("tray_locked"));
                    return;
                }

                window.ForceClose();
                app.Shutdown();
            });

        window.HiddenToTray += () => tray?.ShowBalloon(Localizer.T("tray_hidden"));
        window.LanguageChanged += _ => tray?.UpdateLanguage();

        monitor.BrowserKilled += (_, e) =>
            app.Dispatcher.BeginInvoke(new Action(() =>
                tray?.ShowBalloon(Localizer.F("bal_killed", e.Browser, e.LockoutMinutes))));

        using var showEvent = SelfDefense.CreateShowEvent();
        var listener = new Thread(() =>
        {
            while (showEvent.WaitOne())
            {
                app.Dispatcher.BeginInvoke(new Action(window.ShowFromTray));
            }
        })
        {
            IsBackground = true,
            Name = "GuardianShield-ShowListener"
        };
        listener.Start();

        if (!startHidden)
        {
            window.Show();
        }

        app.Run();

        tray.Dispose();
        return 0;
    }
}
