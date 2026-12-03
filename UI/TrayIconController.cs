using System;
using System.Drawing;
using System.Windows.Forms;

namespace GuardianShieldDesktop.UI;

public sealed class TrayIconController : IDisposable
{
    private readonly NotifyIcon _icon;
    private readonly ToolStripMenuItem _showItem;
    private readonly ToolStripMenuItem _exitItem;

    public TrayIconController(Action showWindow, Action requestExit)
    {
        _showItem = new ToolStripMenuItem();
        _showItem.Click += (_, _) => showWindow();

        _exitItem = new ToolStripMenuItem();
        _exitItem.Click += (_, _) => requestExit();

        var menu = new ContextMenuStrip();
        menu.Items.Add(_showItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_exitItem);

        _icon = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Text = "GuardianShield Desktop",
            ContextMenuStrip = menu,
            Visible = true
        };
        _icon.DoubleClick += (_, _) => showWindow();

        UpdateLanguage();
    }

    public void UpdateLanguage()
    {
        _showItem.Text = Localizer.T("tray_show");
        _exitItem.Text = Localizer.T("tray_exit");
        _icon.ContextMenuStrip!.RightToLeft = Localizer.Arabic ? RightToLeft.Yes : RightToLeft.No;
    }

    public void ShowBalloon(string text)
    {
        try
        {
            _icon.ShowBalloonTip(4000, "GuardianShield", text, ToolTipIcon.Info);
        }
        catch (Exception)
        {
            // Notifications are best effort.
        }
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
        _showItem.Dispose();
        _exitItem.Dispose();
    }
}
