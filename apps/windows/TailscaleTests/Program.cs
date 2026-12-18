using System.Text.Json;
using OpenUU.Shared;

static void Check(bool value, string name)
{
    if (!value) throw new Exception(name);
    Console.WriteLine($"PASS {name}");
}

var status = JsonSerializer.Deserialize<TailStatus>("""
{
  "BackendState": "Running",
  "Self": {"TailscaleIPs":["fd7a:115c:a1e0::1","100.64.0.1"]},
  "Peer": {
    "a":{"ID":"nodeA","HostName":"PC","DNSName":"pc.example.","Online":true,"Active":true,"CurAddr":"public:123","TailscaleIPs":["100.127.0.2"]},
    "b":{"ID":"nodeB","Active":true,"PeerRelay":"other","CurAddr":"stale","TailscaleIPs":["100.65.0.3"]},
    "c":{"ID":"nodeC","Active":false,"CurAddr":"stale","TailscaleIPs":["100.64.0.5"]},
    "d":{"ID":"invalid","TailscaleIPs":["100.128.0.1","192.168.0.2","100.65.4","100.064.0.1"]},
    "e":{"TailscaleIPs":["100.65.0.1"]}
  }
}
""")!;
var peers = status.Peers();
Check(status.Local == "100.64.0.1" && peers.Length == 3, "only stable IDs and canonical tailnet IPv4");
Check(peers.Single(p => p.Direct).Id == "nodeA" && peers.Single(p => p.Id == "nodeB").Active, "active direct vs peer relay vs pending");
var routes = TailStatus.Routes(true, false, "wrong", status.Local, peers, new Dictionary<string,string>{{"nodeA","trusted"}});
Check(!routes.Contains("public:") && !routes.Contains("wrong") && routes.Contains("trusted"), "filtered route snapshot and trusted binding");
foreach (var url in new[]{"http://login.tailscale.com/a","https://login.tailscale.com.invalid/a","https://login.tailscale.com@invalid.test/","https://login.tailscale.com:222/a"})
    Check(new TailStatus {BackendState="NeedsLogin",AuthURL=url}.Login == null, "reject invalid login origin");
Check(new TailStatus {BackendState="NeedsLogin",AuthURL="https://login.tailscale.com/a/xyz"}.Login != null,"accept official login");
Check(new TailStatus {BackendState="Running",AuthURL="https://login.tailscale.com/a/xyz"}.Login == null,"ignore stale login");
var root = Directory.CreateTempSubdirectory("openuu-win-tests-").FullName;
try {
    // A missing endpoint deliberately prevents launching the fixture.
    using var provider = new TailscaleProvider(root, () => null, new(), () => {});
    provider.Select(TailMode.Plugin, true);
    Check(provider.State == "missing" && OpenUUNativeMethods.Only && !OpenUUNativeMethods.HasSocket, "no rollback to Iroh before login");
    var path = Path.Combine(root, "fixture");
    await File.WriteAllTextAsync(path,"test");
    await provider.InstallAsync(path);
    Check(provider.Installed && provider.Mode == TailMode.Plugin && OpenUUNativeMethods.Only, "verified install preserves strict mode");
    await File.WriteAllTextAsync(path,"corrupt");
    try { await provider.InstallAsync(path); throw new Exception("bad file accepted"); }
    catch (InvalidDataException) { }
    Check(File.ReadAllText(Path.Combine(root,"openuu-tailscale.exe")) == "test", "reject mismatched update without replacing installed file");
    provider.Uninstall();
    Check(!provider.Installed && !OpenUUNativeMethods.Only && provider.Mode == TailMode.Off, "uninstall clears routes");
}
finally { Directory.Delete(root, true); }

// --- MouseWheelDirectionResolver unit & roundtrip tests ---
Check(
    MouseWheelDirectionResolver.TryParseDeviceParametersSubKey(
        @"\\?\HID#VID_046D&PID_C52B&MI_01&Col01#7&476e50e&0&0000#{378de44c-56ef-11d1-bc8c-00a0c91405dd}" + "\0",
        out string hidParamPath,
        out bool isHid
    ) &&
    isHid &&
    hidParamPath == @"SYSTEM\CurrentControlSet\Enum\HID\VID_046D&PID_C52B&MI_01&Col01\7&476e50e&0&0000\Device Parameters",
    "parse HID raw input device path into HKLM Device Parameters subkey"
);
Check(
    MouseWheelDirectionResolver.TryParseDeviceParametersSubKey(
        @"\??\ROOT#RDP_MOU#0000#{378de44c-56ef-11d1-bc8c-00a0c91405dd}",
        out _,
        out bool isRdpHid
    ) && !isRdpHid,
    "distinguish non-HID RDP virtual mouse from physical HID mouse"
);
Check(
    !MouseWheelDirectionResolver.TryParseDeviceParametersSubKey(@"\\?\HID#..\evil#0000", out _, out _) &&
    !MouseWheelDirectionResolver.TryParseDeviceParametersSubKey("HID#only_two_parts", out _, out _),
    "reject malformed or traversal raw input device paths"
);
Check(
    MouseWheelDirectionResolver.ParseRegistryBoolFlag(1) &&
    !MouseWheelDirectionResolver.ParseRegistryBoolFlag(0) &&
    MouseWheelDirectionResolver.ParseRegistryBoolFlag("1") &&
    !MouseWheelDirectionResolver.ParseRegistryBoolFlag("0") &&
    MouseWheelDirectionResolver.ParseRegistryBoolFlag("true") &&
    MouseWheelDirectionResolver.ParseRegistryBoolFlag(new byte[] { 1, 0, 0, 0 }) &&
    !MouseWheelDirectionResolver.ParseRegistryBoolFlag(new byte[] { 0, 0, 0, 0 }) &&
    !MouseWheelDirectionResolver.ParseRegistryBoolFlag(null),
    "parse registry DWORD, SZ, and BINARY wheel inversion flags"
);

var defaultInv = MouseWheelDirectionResolver.ComputeEffectiveInversion(
    hasSpecificDevice: false,
    specificDeviceFlipVertical: null,
    specificDeviceFlipHorizontal: null,
    connectedMice: new[] { new ConnectedMouseWheelConfig(IsHidBus: true, FlipVertical: false, FlipHorizontal: false) },
    fallbackHidCatalog: (AnyFlipV: true, AnyFlipH: true), // stale disconnected device must be ignored when active HID mouse is present
    mouhidService: (FlipV: false, FlipH: false),
    userReverseWheelDirection: false
);
Check(defaultInv == new MouseWheelInversion(false, false), "active non-inverted HID mouse ignores stale unplugged HID catalog");

var flipFlopInv = MouseWheelDirectionResolver.ComputeEffectiveInversion(
    hasSpecificDevice: false,
    specificDeviceFlipVertical: null,
    specificDeviceFlipHorizontal: null,
    connectedMice: new[]
    {
        new ConnectedMouseWheelConfig(IsHidBus: false, FlipVertical: null, FlipHorizontal: null), // RDP_MOU
        new ConnectedMouseWheelConfig(IsHidBus: true, FlipVertical: true, FlipHorizontal: true)
    },
    fallbackHidCatalog: (false, false),
    mouhidService: (false, false),
    userReverseWheelDirection: false
);
Check(flipFlopInv == new MouseWheelInversion(true, true), "detect connected HID FlipFlopWheel and FlipFlopHScroll alongside RDP_MOU");

var win11SettingsInv = MouseWheelDirectionResolver.ComputeEffectiveInversion(
    hasSpecificDevice: true,
    specificDeviceFlipVertical: false,
    specificDeviceFlipHorizontal: false,
    connectedMice: Array.Empty<ConnectedMouseWheelConfig>(),
    fallbackHidCatalog: (false, false),
    mouhidService: (false, false),
    userReverseWheelDirection: true
);
Check(win11SettingsInv == new MouseWheelInversion(true, false), "detect Windows 11 ReverseMouseWheelDirection user setting");

var doubleSetCancelInv = MouseWheelDirectionResolver.ComputeEffectiveInversion(
    hasSpecificDevice: true,
    specificDeviceFlipVertical: true,
    specificDeviceFlipHorizontal: false,
    connectedMice: Array.Empty<ConnectedMouseWheelConfig>(),
    fallbackHidCatalog: (false, false),
    mouhidService: (false, false),
    userReverseWheelDirection: true
);
Check(doubleSetCancelInv == new MouseWheelInversion(false, false), "simultaneous FlipFlopWheel=1 and ReverseMouseWheelDirection=1 cancel out via XOR");

var headlessHostInv = MouseWheelDirectionResolver.ComputeEffectiveInversion(
    hasSpecificDevice: false,
    specificDeviceFlipVertical: null,
    specificDeviceFlipHorizontal: null,
    connectedMice: new[] { new ConnectedMouseWheelConfig(IsHidBus: false, FlipVertical: null, FlipHorizontal: null) },
    fallbackHidCatalog: (AnyFlipV: true, AnyFlipH: false),
    mouhidService: (false, false),
    userReverseWheelDirection: false
);
Check(headlessHostInv == new MouseWheelInversion(true, false), "headless Windows Host falls back to configured HID catalog FlipFlopWheel");

// End-to-end physical wheel DOWN (-120 physical; OS delivers +120 when local Windows reversed wheel):
int osDeliveredDelta = +120;
int clientReportedPhysicalDelta = MouseWheelDirectionResolver.NormalizeClientVerticalWheelDelta(osDeliveredDelta, win11SettingsInv);
Check(clientReportedPhysicalDelta == -120, "reversed Windows controller restores true physical wheel direction (-120)");

float wireLines = clientReportedPhysicalDelta / 120f * 3f; // -3f physical wheel down
var (_, hostReversedDy) = MouseWheelDirectionResolver.ApplyHostWheelInversion(0f, wireLines, isContinuous: false, flipFlopInv);
var (_, hostDefaultDy) = MouseWheelDirectionResolver.ApplyHostWheelInversion(0f, wireLines, isContinuous: false, defaultInv);
var (_, hostContinuousDy) = MouseWheelDirectionResolver.ApplyHostWheelInversion(0f, -24f, isContinuous: true, flipFlopInv);
Check(hostReversedDy == +3f && hostDefaultDy == -3f && hostContinuousDy == -24f, "Windows host applies wheel inversion only to discrete wheel events");

namespace OpenUU.Shared
{
    internal static class AppVersion { public static string Display => "test"; }
    internal static class OpenUUNativeMethods
    {
        public static bool Only, HasSocket;
        public static int openuu_set_tailscale_json(string json)
        {
            using var doc = JsonDocument.Parse(json);
            Only = doc.RootElement.GetProperty("only").GetBoolean();
            HasSocket = doc.RootElement.GetProperty("socket").ValueKind != JsonValueKind.Null;
            return 0;
        }
    }
}
