using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace GuardianShieldDesktop.Core;

public sealed class HardeningResult
{
    public List<string> Actions { get; } = new();
    public List<string> Errors { get; } = new();
    public bool Success => Errors.Count == 0;
}

public sealed record HardeningStatus(bool DnsLocked, bool HostsLocked, bool PoliciesLocked)
{
    public bool AllLocked => DnsLocked && HostsLocked && PoliciesLocked;
    public bool AnyLocked => DnsLocked || HostsLocked || PoliciesLocked;
}

public static class NetworkAndPolicyHardener
{
    public const string HostsBeginMarker = "# BEGIN GUARDIANSHIELD";
    public const string HostsEndMarker = "# END GUARDIANSHIELD";

    private const string ResourceName = "GuardianShieldDesktop.Resources.blacklist_rules.json";

    // Set to false if you develop unpacked browser extensions and need developer mode.
    private const bool BlockExtensionDeveloperMode = true;

    private static readonly string[] FamilyDnsV4 = { "1.1.1.3", "1.0.0.3" };
    private static readonly string[] FamilyDnsV6 = { "2606:4700:4700::1113", "2606:4700:4700::1003" };

    private static readonly string[] VirtualAdapterTokens =
    {
        "Hyper-V", "VMware", "VirtualBox", "Npcap", "Pseudo-Interface", "Bluetooth"
    };

    private static readonly string[] ChromiumPolicyKeys =
    {
        @"SOFTWARE\Policies\Google\Chrome",
        @"SOFTWARE\Policies\Microsoft\Edge",
        @"SOFTWARE\Policies\BraveSoftware\Brave",
        @"SOFTWARE\Policies\Chromium",
        @"SOFTWARE\Policies\Vivaldi"
    };

    private static readonly string[] ChromiumPolicyValueNames =
    {
        "DnsOverHttpsMode", "BuiltInDnsClientEnabled", "BrowserGuestModeEnabled",
        "ForceGoogleSafeSearch", "ForceYouTubeRestrict", "ExtensionDeveloperModeSettings"
    };

    private const string FirefoxPolicyKey = @"SOFTWARE\Policies\Mozilla\Firefox";
    private const string DnscacheKey = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";

    private static readonly string[] GoogleCountrySuffixes =
    {
        "com", "com.eg", "com.sa", "ae", "co.uk", "de", "fr", "es", "it", "ru", "nl", "pl", "ca", "com.au",
        "co.in", "com.br", "com.tr", "co.jp", "com.mx", "com.pk", "com.ng", "co.za", "com.ar", "se", "ch",
        "at", "be", "pt", "gr", "ie", "co.id", "com.my", "com.sg", "com.ph", "com.vn", "co.th", "co.kr",
        "dz", "com.ly", "co.ma", "com.tn", "jo", "com.kw", "com.qa", "com.lb", "iq", "com.om", "com.bh"
    };

    private static readonly string[] YouTubeHosts =
    {
        "www.youtube.com", "m.youtube.com", "youtube.com", "youtubei.googleapis.com",
        "youtube.googleapis.com", "www.youtube-nocookie.com"
    };

    private static readonly Regex DomainRegex = new(
        @"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static string HostsPath => Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");

    public static HardeningResult ApplyAll()
    {
        var result = new HardeningResult();
        Guard(result, "DNS enforcement", () => EnforceFamilyDns(result));
        Guard(result, "Browser and DoH policies", () => ApplyBrowserPolicies(result));
        Guard(result, "Hosts file", () => UpdateHostsFile(result));
        Guard(result, "DNS cache flush", () => FlushDnsCache(result));
        return result;
    }

    /// <summary>Reverts everything ApplyAll changed. Used by the time-locked uninstall.</summary>
    public static HardeningResult RemoveAll()
    {
        var result = new HardeningResult();
        Guard(result, "Hosts cleanup", () =>
        {
            string path = HostsPath;
            if (!File.Exists(path)) return;
            string existing = File.ReadAllText(path);
            string cleaned = StripManagedBlock(existing).TrimEnd('\r', '\n', ' ', '\t');
            WriteWithRetry(path, cleaned.Length > 0 ? cleaned + "\r\n" : string.Empty);
            result.Actions.Add("Managed hosts block removed.");
        });
        Guard(result, "DNS reset", () => ResetDnsToDhcp(result));
        Guard(result, "Policy cleanup", () => RemovePolicies(result));
        Guard(result, "DNS cache flush", () => FlushDnsCache(result));
        return result;
    }

    public static HardeningStatus GetStatus()
    {
        bool dns = true;
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (IsEligibleAdapter(nic) && !AlreadyUsingFamilyDns(nic))
                {
                    dns = false;
                    break;
                }
            }
        }
        catch (Exception)
        {
            dns = false;
        }

        bool hosts = false;
        try
        {
            string path = HostsPath;
            hosts = File.Exists(path) && File.ReadAllText(path).Contains(HostsBeginMarker, StringComparison.Ordinal);
        }
        catch (Exception)
        {
            hosts = false;
        }

        bool policies = false;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(ChromiumPolicyKeys[0]);
            policies = string.Equals(key?.GetValue("DnsOverHttpsMode") as string, "off", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception)
        {
            policies = false;
        }

        return new HardeningStatus(dns, hosts, policies);
    }

    private static void Guard(HardeningResult result, string stage, Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex)
        {
            result.Errors.Add($"{stage} failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    // ------------------------------------------------------------------ DNS

    private static void EnforceFamilyDns(HardeningResult result)
    {
        int changed = 0;

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!IsEligibleAdapter(nic)) continue;

            string name = nic.Name;
            if (name.Contains('"'))
            {
                result.Errors.Add($"Skipped adapter with unsupported name: {name}");
                continue;
            }

            if (AlreadyUsingFamilyDns(nic))
            {
                result.Actions.Add($"DNS already enforced on '{name}'.");
                continue;
            }

            var (c1, o1) = RunProcess("netsh.exe",
                $"interface ip set dnsservers name=\"{name}\" source=static address={FamilyDnsV4[0]} register=none validate=no");
            if (c1 != 0)
            {
                result.Errors.Add($"netsh set primary DNS failed on '{name}': {o1.Trim()}");
                continue;
            }

            var (c2, o2) = RunProcess("netsh.exe",
                $"interface ip add dnsservers name=\"{name}\" address={FamilyDnsV4[1]} index=2 validate=no");
            if (c2 != 0)
            {
                result.Errors.Add($"netsh add secondary DNS failed on '{name}': {o2.Trim()}");
            }

            if (nic.Supports(NetworkInterfaceComponent.IPv6))
            {
                var (c3, _) = RunProcess("netsh.exe",
                    $"interface ipv6 set dnsservers name=\"{name}\" source=static address={FamilyDnsV6[0]} register=none validate=no");
                if (c3 == 0)
                {
                    RunProcess("netsh.exe",
                        $"interface ipv6 add dnsservers name=\"{name}\" address={FamilyDnsV6[1]} index=2 validate=no");
                }
                else
                {
                    result.Actions.Add($"IPv6 DNS not set on '{name}' (IPv6 unavailable on this adapter).");
                }
            }

            result.Actions.Add($"Cloudflare Family DNS enforced on '{name}'.");
            changed++;
        }

        if (changed == 0)
        {
            result.Actions.Add("No adapters required DNS changes.");
        }
    }

    private static void ResetDnsToDhcp(HardeningResult result)
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!IsEligibleAdapter(nic)) continue;
            string name = nic.Name;
            if (name.Contains('"')) continue;

            RunProcess("netsh.exe", $"interface ip set dnsservers name=\"{name}\" source=dhcp");
            if (nic.Supports(NetworkInterfaceComponent.IPv6))
            {
                RunProcess("netsh.exe", $"interface ipv6 set dnsservers name=\"{name}\" source=dhcp");
            }
            result.Actions.Add($"DNS reset to automatic on '{name}'.");
        }
    }

    private static bool IsEligibleAdapter(NetworkInterface nic)
    {
        if (nic.OperationalStatus != OperationalStatus.Up) return false;
        if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) return false;
        if (!nic.Supports(NetworkInterfaceComponent.IPv4)) return false;

        string description = nic.Description ?? string.Empty;
        foreach (var token in VirtualAdapterTokens)
        {
            if (description.Contains(token, StringComparison.OrdinalIgnoreCase)) return false;
        }

        return nic.GetIPProperties().GatewayAddresses.Any(g =>
            !g.Address.Equals(IPAddress.Any) && !g.Address.Equals(IPAddress.IPv6Any));
    }

    private static bool AlreadyUsingFamilyDns(NetworkInterface nic)
    {
        var dns = nic.GetIPProperties().DnsAddresses.Select(a => a.ToString()).ToList();
        if (dns.Count == 0) return false;

        var allowed = new HashSet<string>(FamilyDnsV4.Concat(FamilyDnsV6), StringComparer.OrdinalIgnoreCase);
        if (!dns.All(a => allowed.Contains(a))) return false;

        return FamilyDnsV4.All(v4 => dns.Contains(v4));
    }

    // ------------------------------------------------------------- Policies

    private static void ApplyBrowserPolicies(HardeningResult result)
    {
        foreach (var keyPath in ChromiumPolicyKeys)
        {
            using var key = Registry.LocalMachine.CreateSubKey(keyPath, true)
                            ?? throw new InvalidOperationException($"Cannot open HKLM\\{keyPath}");

            key.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
            key.SetValue("BuiltInDnsClientEnabled", 0, RegistryValueKind.DWord);
            key.SetValue("BrowserGuestModeEnabled", 0, RegistryValueKind.DWord);
            key.SetValue("ForceGoogleSafeSearch", 1, RegistryValueKind.DWord);
            key.SetValue("ForceYouTubeRestrict", 2, RegistryValueKind.DWord);

            if (BlockExtensionDeveloperMode)
            {
                key.SetValue("ExtensionDeveloperModeSettings", 1, RegistryValueKind.DWord);
            }

            result.Actions.Add($"Policies applied: HKLM\\{keyPath}");
        }

        using (var firefox = Registry.LocalMachine.CreateSubKey(FirefoxPolicyKey, true)
                             ?? throw new InvalidOperationException("Cannot open Firefox policy key"))
        {
            firefox.SetValue("BlockAboutConfig", 1, RegistryValueKind.DWord);
            firefox.SetValue("DisableSafeMode", 1, RegistryValueKind.DWord);

            using var doh = firefox.CreateSubKey("DNSOverHTTPS", true)
                            ?? throw new InvalidOperationException("Cannot open Firefox DNSOverHTTPS key");
            doh.SetValue("Enabled", 0, RegistryValueKind.DWord);
            doh.SetValue("Locked", 1, RegistryValueKind.DWord);
        }
        result.Actions.Add($"Policies applied: HKLM\\{FirefoxPolicyKey}");

        try
        {
            using var dnscache = Registry.LocalMachine.CreateSubKey(DnscacheKey, true);
            dnscache?.SetValue("EnableAutoDoh", 0, RegistryValueKind.DWord);
            result.Actions.Add("Windows automatic DoH upgrade disabled.");
        }
        catch (Exception ex)
        {
            result.Actions.Add($"Windows auto-DoH setting skipped: {ex.Message}");
        }
    }

    private static void RemovePolicies(HardeningResult result)
    {
        foreach (var keyPath in ChromiumPolicyKeys)
        {
            using var key = Registry.LocalMachine.OpenSubKey(keyPath, true);
            if (key == null) continue;
            foreach (var valueName in ChromiumPolicyValueNames)
            {
                key.DeleteValue(valueName, false);
            }
        }

        using (var firefox = Registry.LocalMachine.OpenSubKey(FirefoxPolicyKey, true))
        {
            if (firefox != null)
            {
                firefox.DeleteValue("BlockAboutConfig", false);
                firefox.DeleteValue("DisableSafeMode", false);
                firefox.DeleteSubKeyTree("DNSOverHTTPS", false);
            }
        }

        using (var dnscache = Registry.LocalMachine.OpenSubKey(DnscacheKey, true))
        {
            dnscache?.DeleteValue("EnableAutoDoh", false);
        }

        result.Actions.Add("Browser and DoH policies removed.");
    }

    // ---------------------------------------------------------------- Hosts

    private static void UpdateHostsFile(HardeningResult result)
    {
        string hostsPath = HostsPath;
        string existing = File.Exists(hostsPath) ? File.ReadAllText(hostsPath) : string.Empty;

        string cleaned = StripManagedBlock(existing).TrimEnd('\r', '\n', ' ', '\t');
        string block = BuildManagedBlock(LoadBlockedDomains());
        string finalContent = (cleaned.Length > 0 ? cleaned + "\r\n\r\n" : string.Empty) + block;

        if (string.Equals(finalContent, existing, StringComparison.Ordinal))
        {
            result.Actions.Add("Hosts file already up to date.");
            return;
        }

        string backup = hostsPath + ".guardianshield.bak";
        if (File.Exists(hostsPath) && !File.Exists(backup))
        {
            File.Copy(hostsPath, backup, false);
        }

        WriteWithRetry(hostsPath, finalContent);
        result.Actions.Add("Hosts file updated (adult domains blocked, SafeSearch / Restricted Mode enforced).");
    }

    private static void WriteWithRetry(string path, string content)
    {
        const int maxAttempts = 6;
        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.SetAttributes(path, FileAttributes.Normal);
                }
                File.WriteAllText(path, content, new UTF8Encoding(false));
                return;
            }
            catch (IOException) when (attempt < maxAttempts)
            {
                Thread.Sleep(500);
            }
            catch (UnauthorizedAccessException) when (attempt < maxAttempts)
            {
                Thread.Sleep(500);
            }
        }
    }

    private static string StripManagedBlock(string content)
    {
        if (string.IsNullOrEmpty(content)) return string.Empty;

        var kept = new List<string>();
        bool inside = false;

        foreach (var rawLine in content.Replace("\r\n", "\n").Split('\n'))
        {
            string line = rawLine.Trim();

            if (!inside)
            {
                if (line.Equals(HostsBeginMarker, StringComparison.OrdinalIgnoreCase))
                {
                    inside = true;
                    continue;
                }
                kept.Add(rawLine);
                continue;
            }

            if (line.Equals(HostsEndMarker, StringComparison.OrdinalIgnoreCase))
            {
                inside = false;
                continue;
            }

            // Missing end marker safety: only drop lines that look managed (blank, comment, or IP mapping).
            if (line.Length == 0 || line.StartsWith('#') || FirstTokenIsIp(line))
            {
                continue;
            }

            inside = false;
            kept.Add(rawLine);
        }

        return string.Join("\r\n", kept);
    }

    private static bool FirstTokenIsIp(string line)
    {
        int space = line.IndexOfAny(new[] { ' ', '\t' });
        string token = space < 0 ? line : line.Substring(0, space);
        return IPAddress.TryParse(token, out _);
    }

    private static string BuildManagedBlock(IReadOnlyList<string> blockedDomains)
    {
        string googleIp = ResolveIPv4OrFallback("forcesafesearch.google.com", "216.239.38.120");
        string bingIp = ResolveIPv4OrFallback("strict.bing.com", "204.79.197.220");
        string youtubeIp = ResolveIPv4OrFallback("restrict.youtube.com", "216.239.38.120");

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder();
        sb.Append(HostsBeginMarker).Append("\r\n");
        sb.Append("# Managed by GuardianShield Desktop. Anything between these markers is overwritten.\r\n");

        sb.Append("# Google SafeSearch (forcesafesearch.google.com)\r\n");
        foreach (var suffix in GoogleCountrySuffixes)
        {
            AppendMapping(sb, seen, googleIp, "www.google." + suffix);
            AppendMapping(sb, seen, googleIp, "google." + suffix);
        }

        sb.Append("# Bing Strict (strict.bing.com)\r\n");
        AppendMapping(sb, seen, bingIp, "www.bing.com");
        AppendMapping(sb, seen, bingIp, "bing.com");

        sb.Append("# YouTube Restricted Mode (restrict.youtube.com)\r\n");
        foreach (var host in YouTubeHosts)
        {
            AppendMapping(sb, seen, youtubeIp, host);
        }

        sb.Append("# Adult domains\r\n");
        foreach (var domain in blockedDomains)
        {
            AppendMapping(sb, seen, "0.0.0.0", domain);
            if (!domain.StartsWith("www.", StringComparison.Ordinal))
            {
                AppendMapping(sb, seen, "0.0.0.0", "www." + domain);
            }
        }

        sb.Append(HostsEndMarker).Append("\r\n");
        return sb.ToString();
    }

    private static void AppendMapping(StringBuilder sb, HashSet<string> seen, string ip, string host)
    {
        if (seen.Add(host))
        {
            sb.Append(ip).Append(' ').Append(host).Append("\r\n");
        }
    }

    private static string ResolveIPv4OrFallback(string host, string fallback)
    {
        try
        {
            var task = Task.Run(() => Dns.GetHostAddresses(host));
            if (task.Wait(3000))
            {
                var ip = task.Result.FirstOrDefault(a =>
                    a.AddressFamily == AddressFamily.InterNetwork &&
                    !IPAddress.IsLoopback(a) &&
                    !a.Equals(IPAddress.Any));
                if (ip != null) return ip.ToString();
            }
        }
        catch
        {
            // Offline or filtered: use the well-known fallback address.
        }
        return fallback;
    }

    private static IReadOnlyList<string> LoadBlockedDomains()
    {
        var assembly = Assembly.GetExecutingAssembly();
        using var stream = assembly.GetManifestResourceStream(ResourceName)
                           ?? throw new InvalidOperationException($"Embedded resource not found: {ResourceName}");
        using var doc = JsonDocument.Parse(stream);

        var domains = new List<string>();
        if (doc.RootElement.TryGetProperty("blocked_domains_and_tlds", out var section) &&
            section.TryGetProperty("domains", out var array) &&
            array.ValueKind == JsonValueKind.Array)
        {
            foreach (var element in array.EnumerateArray())
            {
                string? value = element.GetString()?.Trim().ToLowerInvariant();
                if (!string.IsNullOrEmpty(value) && DomainRegex.IsMatch(value))
                {
                    domains.Add(value);
                }
            }
        }

        return domains.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void FlushDnsCache(HardeningResult result)
    {
        var (code, output) = RunProcess("ipconfig.exe", "/flushdns");
        if (code == 0)
        {
            result.Actions.Add("DNS cache flushed.");
        }
        else
        {
            result.Errors.Add($"ipconfig /flushdns failed: {output.Trim()}");
        }
    }

    // -------------------------------------------------------------- Helpers

    private static (int ExitCode, string Output) RunProcess(string fileName, string arguments, int timeoutMs = 20000)
    {
        var startInfo = new ProcessStartInfo(fileName, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var process = Process.Start(startInfo)
                            ?? throw new InvalidOperationException($"Could not start {fileName}");

        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();

        if (!process.WaitForExit(timeoutMs))
        {
            try { process.Kill(true); } catch { }
            return (-1, $"{fileName} timed out");
        }

        Task.WaitAll(stdout, stderr);
        return (process.ExitCode, stdout.Result + stderr.Result);
    }
}
