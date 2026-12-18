using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32;

namespace OpenUU.Shared;

/// <summary>
/// Effective local Windows discrete mouse-wheel inversion state.
/// </summary>
public readonly record struct MouseWheelInversion(bool InvertVertical, bool InvertHorizontal)
{
    public static readonly MouseWheelInversion None = new(false, false);
}

/// <summary>
/// Per-device <c>FlipFlopWheel</c> / <c>FlipFlopHScroll</c> snapshot for a connected mouse entry.
/// </summary>
public readonly record struct ConnectedMouseWheelConfig(bool IsHidBus, bool? FlipVertical, bool? FlipHorizontal);

/// <summary>
/// Detects whether Windows has reversed the physical mouse wheel direction (via Windows 11 24H2+
/// <c>HKCU\Control Panel\Mouse\ReverseMouseWheelDirection</c>, per-device HID
/// <c>HKLM\SYSTEM\CurrentControlSet\Enum\...\Device Parameters\FlipFlopWheel</c> / <c>FlipFlopHScroll</c>,
/// or <c>HKLM\SYSTEM\CurrentControlSet\Services\mouhid\Parameters</c>), and normalizes discrete wheel
/// deltas across the OpenUU wire boundary:
/// <list type="bullet">
///   <item><description><b>Windows Controller (<c>ProxyWindow</c>)</b>: un-inverts OS-flipped <c>WM_MOUSEWHEEL</c> / <c>WM_MOUSEHWHEEL</c> deltas so the controller reports true physical wheel direction without double-inverting against remote hosts (such as macOS Natural Scrolling or another reversed Windows host).</description></item>
///   <item><description><b>Windows Host (<c>InputInjector</c>)</b>: applies the host's configured discrete wheel inversion before <c>SendInput(MOUSEEVENTF_WHEEL / MOUSEEVENTF_HWHEEL)</c>, which injects above <c>mouhid.sys</c> and hardware mouse processing.</description></item>
/// </list>
/// </summary>
public static class MouseWheelDirectionResolver
{
    internal const int WM_INPUT = 0x00FF;
    internal const int WM_MOUSEHWHEEL = 0x020E;

    internal const uint RIM_TYPEMOUSE = 0;
    internal const uint RIM_TYPEHID = 2;
    internal const uint RID_INPUT = 0x10000003;
    internal const uint RIDI_DEVICENAME = 0x20000007;
    internal const uint RIDI_DEVICEINFO = 0x2000000B;

    internal const ushort RI_MOUSE_WHEEL = 0x0400;
    internal const ushort RI_MOUSE_HWHEEL = 0x0800;

    internal const ushort HID_USAGE_PAGE_GENERIC = 0x0001;
    internal const ushort HID_USAGE_GENERIC_MOUSE = 0x0002;
    internal const ushort HID_USAGE_PAGE_DIGITIZER = 0x000D;
    internal const ushort HID_USAGE_DIGITIZER_TOUCH_PAD = 0x0005;

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008;
    private const int TokenUserClass = 1;

    private const long CacheTtlMs = 1000;
    private const string MouseControlPanelSubKey = @"Control Panel\Mouse";
    private const string ReverseMouseWheelValueName = "ReverseMouseWheelDirection";
    private const string MouhidParametersSubKey = @"SYSTEM\CurrentControlSet\Services\mouhid\Parameters";
    private const string HidEnumRootSubKey = @"SYSTEM\CurrentControlSet\Enum\HID";
    private const string FlipFlopWheelValueName = "FlipFlopWheel";
    private const string FlipFlopHScrollValueName = "FlipFlopHScroll";

    private static readonly object CacheLock = new();
    private static long _lastSnapshotTickMs;
    private static bool _cachedUserReverseUserMode;
    private static bool _cachedUserReverseSystemMode;
    private static bool _cachedSystemUserReversePopulated;
    private static (bool FlipV, bool FlipH) _cachedMouhidService;
    private static (bool AnyFlipV, bool AnyFlipH) _cachedHidCatalogFallback;
    private static List<ConnectedMouseWheelConfig> _cachedConnectedMice = new();
    private static Dictionary<IntPtr, (bool? FlipV, bool? FlipH)> _cachedByDeviceHandle = new();
    private static bool _cachedHasPrecisionTouchpad;

    [StructLayout(LayoutKind.Sequential)]
    internal struct RAWINPUTDEVICE
    {
        public ushort usUsagePage;
        public ushort usUsage;
        public uint dwFlags;
        public IntPtr hwndTarget;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RAWINPUTDEVICELIST
    {
        public IntPtr hDevice;
        public uint dwType;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RAWINPUTHEADER
    {
        public uint dwType;
        public uint dwSize;
        public IntPtr hDevice;
        public IntPtr wParam;
    }

    // Explicit layout preserves the 2-byte alignment padding between `usFlags` and the 4-byte `ulButtons` union in Win32 `RAWMOUSE`.
    [StructLayout(LayoutKind.Explicit)]
    private struct RAWMOUSE
    {
        [FieldOffset(0)] public ushort usFlags;
        [FieldOffset(4)] public uint ulButtons;
        [FieldOffset(4)] public ushort usButtonFlags;
        [FieldOffset(6)] public ushort usButtonData;
        [FieldOffset(8)] public uint ulRawButtons;
        [FieldOffset(12)] public int lLastX;
        [FieldOffset(16)] public int lLastY;
        [FieldOffset(20)] public uint ulExtraInformation;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RID_DEVICE_INFO_MOUSE
    {
        public uint dwId;
        public uint dwNumberOfButtons;
        public uint dwSampleRate;
        public int fHasHorizontalWheel;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RID_DEVICE_INFO_KEYBOARD
    {
        public uint dwType;
        public uint dwSubType;
        public uint dwKeyboardMode;
        public uint dwNumberOfFunctionKeys;
        public uint dwNumberOfIndicators;
        public uint dwNumberOfKeysTotal;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RID_DEVICE_INFO_HID
    {
        public uint dwVendorId;
        public uint dwProductId;
        public uint dwVersionNumber;
        public ushort usUsagePage;
        public ushort usUsage;
    }

    [StructLayout(LayoutKind.Explicit)]
    private struct RID_DEVICE_INFO_UNION
    {
        [FieldOffset(0)] public RID_DEVICE_INFO_MOUSE mouse;
        [FieldOffset(0)] public RID_DEVICE_INFO_KEYBOARD keyboard;
        [FieldOffset(0)] public RID_DEVICE_INFO_HID hid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RID_DEVICE_INFO
    {
        public uint cbSize;
        public uint dwType;
        public RID_DEVICE_INFO_UNION U;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_USER
    {
        public SID_AND_ATTRIBUTES User;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool RegisterRawInputDevices(
        [In] RAWINPUTDEVICE[] pRawInputDevices,
        uint uiNumDevices,
        uint cbSize
    );

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint GetRawInputData(
        IntPtr hRawInput,
        uint uiCommand,
        IntPtr pData,
        ref uint pcbSize,
        uint cbSizeHeader
    );

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint GetRawInputDeviceList(
        [Out] RAWINPUTDEVICELIST[]? pRawInputDeviceList,
        ref uint puiNumDevices,
        uint cbSize
    );

    [DllImport("user32.dll", EntryPoint = "GetRawInputDeviceInfoW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetRawInputDeviceInfoName(
        IntPtr hDevice,
        uint uiCommand,
        IntPtr pData,
        ref uint pcbSize
    );

    [DllImport("user32.dll", EntryPoint = "GetRawInputDeviceInfoW", SetLastError = true)]
    private static extern uint GetRawInputDeviceInfoStruct(
        IntPtr hDevice,
        uint uiCommand,
        ref RID_DEVICE_INFO pData,
        ref uint pcbSize
    );

    [DllImport("user32.dll")]
    private static extern IntPtr GetShellWindow();

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(
        IntPtr tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        int tokenInformationLength,
        out int returnLength
    );

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr hObject);

    /// <summary>
    /// Converts a Raw Input device interface name (e.g.
    /// <c>\\?\HID#VID_046D&amp;PID_C52B&amp;MI_01&amp;Col01#7&amp;476e50e&amp;0&amp;0000#{378de44c-...}</c>)
    /// into its <c>HKLM</c> <c>Device Parameters</c> registry subkey path.
    /// </summary>
    public static bool TryParseDeviceParametersSubKey(
        string? rawDeviceName,
        out string deviceParametersSubKey,
        out bool isHidBus
    )
    {
        deviceParametersSubKey = "";
        isHidBus = false;
        if (string.IsNullOrWhiteSpace(rawDeviceName))
            return false;

        ReadOnlySpan<char> span = rawDeviceName.AsSpan().Trim().TrimEnd('\0').Trim();
        if (span.StartsWith(@"\\?\".AsSpan(), StringComparison.Ordinal) ||
            span.StartsWith(@"\??\".AsSpan(), StringComparison.Ordinal))
        {
            span = span[4..];
        }
        else
        {
            while (span.Length > 0 && (span[0] == '\\' || span[0] == '?'))
                span = span[1..];
        }

        string cleaned = span.ToString();
        string[] parts = cleaned.Split('#', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3)
            return false;

        string bus = parts[0].Trim();
        string dev = parts[1].Trim();
        string inst = parts[2].Trim();
        if (bus.Length == 0 || dev.Length == 0 || inst.Length == 0)
            return false;
        if (ContainsInvalidSubKeySegment(bus) || ContainsInvalidSubKeySegment(dev) || ContainsInvalidSubKeySegment(inst))
            return false;

        isHidBus = bus.Equals("HID", StringComparison.OrdinalIgnoreCase);
        deviceParametersSubKey = $@"SYSTEM\CurrentControlSet\Enum\{bus}\{dev}\{inst}\Device Parameters";
        return true;
    }

    private static bool ContainsInvalidSubKeySegment(string segment) =>
        segment.Contains('\\') || segment.Contains('/') || segment.Contains("..", StringComparison.Ordinal);

    /// <summary>
    /// Parses a Windows registry DWORD, SZ, or BINARY flag as a boolean (<c>!= 0</c>).
    /// </summary>
    public static bool ParseRegistryBoolFlag(object? value) => value switch
    {
        null => false,
        bool b => b,
        int i => i != 0,
        uint u => u != 0,
        long l => l != 0,
        ulong ul => ul != 0,
        short s => s != 0,
        ushort us => us != 0,
        byte by => by != 0,
        sbyte sb => sb != 0,
        byte[] bytes => bytes.Any(b => b != 0),
        string str => ParseStringBoolFlag(str),
        _ => false
    };

    private static bool ParseStringBoolFlag(string raw)
    {
        string trimmed = raw.Trim();
        if (trimmed.Length == 0)
            return false;
        if (long.TryParse(trimmed, out long numeric))
            return numeric != 0;
        return trimmed.Equals("true", StringComparison.OrdinalIgnoreCase) ||
               trimmed.Equals("yes", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Pure resolution combining per-device / service <c>mouhid.sys</c> <c>FlipFlopWheel</c> &amp; <c>FlipFlopHScroll</c>
    /// with per-user Windows 11 <c>ReverseMouseWheelDirection</c>.
    /// Because <c>mouhid.sys</c> and <c>win32k</c> each invert the hardware wheel stream independently,
    /// having both <c>FlipFlopWheel=1</c> and <c>ReverseMouseWheelDirection=1</c> active simultaneously cancels out (<c>XOR</c>).
    /// </summary>
    public static MouseWheelInversion ComputeEffectiveInversion(
        bool hasSpecificDevice,
        bool? specificDeviceFlipVertical,
        bool? specificDeviceFlipHorizontal,
        IReadOnlyList<ConnectedMouseWheelConfig> connectedMice,
        (bool AnyFlipV, bool AnyFlipH) fallbackHidCatalog,
        (bool FlipV, bool FlipH) mouhidService,
        bool userReverseWheelDirection
    )
    {
        bool driverFlipV;
        bool driverFlipH;

        if (hasSpecificDevice)
        {
            driverFlipV = specificDeviceFlipVertical ?? mouhidService.FlipV;
            driverFlipH = specificDeviceFlipHorizontal ?? mouhidService.FlipH;
        }
        else
        {
            bool anyHidMouse = false;
            bool hidFlipV = false;
            bool hidFlipH = false;
            bool nonHidExplicitFlipV = false;
            bool nonHidExplicitFlipH = false;

            for (int i = 0; i < connectedMice.Count; i++)
            {
                var m = connectedMice[i];
                if (m.IsHidBus)
                {
                    anyHidMouse = true;
                    if (m.FlipVertical ?? mouhidService.FlipV)
                        hidFlipV = true;
                    if (m.FlipHorizontal ?? mouhidService.FlipH)
                        hidFlipH = true;
                }
                else
                {
                    if (m.FlipVertical == true)
                        nonHidExplicitFlipV = true;
                    if (m.FlipHorizontal == true)
                        nonHidExplicitFlipH = true;
                }
            }

            if (anyHidMouse)
            {
                driverFlipV = hidFlipV;
                driverFlipH = hidFlipH;
            }
            else if (nonHidExplicitFlipV || nonHidExplicitFlipH)
            {
                driverFlipV = nonHidExplicitFlipV || mouhidService.FlipV;
                driverFlipH = nonHidExplicitFlipH || mouhidService.FlipH;
            }
            else
            {
                // Headless Windows Host fallback (no physical HID mouse currently plugged in)
                driverFlipV = fallbackHidCatalog.AnyFlipV || mouhidService.FlipV;
                driverFlipH = fallbackHidCatalog.AnyFlipH || mouhidService.FlipH;
            }
        }

        return new MouseWheelInversion(
            InvertVertical: driverFlipV ^ userReverseWheelDirection,
            InvertHorizontal: driverFlipH
        );
    }

    /// <summary>
    /// Normalizes a Windows Client <c>WM_MOUSEWHEEL</c> delta back to physical wheel direction.
    /// </summary>
    public static int NormalizeClientVerticalWheelDelta(int osWheelDelta, MouseWheelInversion localInversion) =>
        localInversion.InvertVertical ? -osWheelDelta : osWheelDelta;

    /// <summary>
    /// Normalizes a Windows Client <c>WM_MOUSEHWHEEL</c> delta back to physical tilt-wheel direction.
    /// </summary>
    public static int NormalizeClientHorizontalWheelDelta(int osHWheelDelta, MouseWheelInversion localInversion) =>
        localInversion.InvertHorizontal ? -osHWheelDelta : osHWheelDelta;

    /// <summary>
    /// Applies a Windows Host's configured discrete wheel inversion before <c>SendInput(MOUSEEVENTF_WHEEL / MOUSEEVENTF_HWHEEL)</c>.
    /// Continuous pixel/gesture streams (touchscreen or Precision/Magic Trackpad, <paramref name="isContinuous"/> = <c>true</c>)
    /// remain untouched because Windows mouse wheel inversion only governs discrete mouse wheels.
    /// </summary>
    public static (float EffectiveDeltaX, float EffectiveDeltaY) ApplyHostWheelInversion(
        float wireDeltaX,
        float wireDeltaY,
        bool isContinuous,
        MouseWheelInversion hostInversion
    )
    {
        if (isContinuous)
            return (wireDeltaX, wireDeltaY);

        return (
            hostInversion.InvertHorizontal ? -wireDeltaX : wireDeltaX,
            hostInversion.InvertVertical ? -wireDeltaY : wireDeltaY
        );
    }

    /// <summary>
    /// Registers focus-scoped Raw Input mouse observation (<c>dwFlags = 0</c>) on <paramref name="hwnd"/>
    /// so <c>ProxyWindow</c> can identify the exact hardware mouse handle (<c>hDevice</c>) for incoming wheel ticks
    /// without intercepting legacy messages or consuming CPU while unfocused.
    /// </summary>
    public static bool TryRegisterWindowRawMouseObserver(IntPtr hwnd)
    {
        if (!OperatingSystem.IsWindows() || hwnd == IntPtr.Zero)
            return false;
        try
        {
            var rid = new[]
            {
                new RAWINPUTDEVICE
                {
                    usUsagePage = HID_USAGE_PAGE_GENERIC,
                    usUsage = HID_USAGE_GENERIC_MOUSE,
                    dwFlags = 0,
                    hwndTarget = hwnd
                }
            };
            return RegisterRawInputDevices(rid, 1, (uint)Marshal.SizeOf<RAWINPUTDEVICE>());
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Inspects a <c>WM_INPUT</c> message <paramref name="lParam"/> to determine whether it carries a vertical
    /// or horizontal mouse wheel report and extracts its originating <paramref name="deviceHandle"/>.
    /// </summary>
    public static unsafe bool TryExtractRawMouseWheelSource(
        IntPtr lParam,
        out IntPtr deviceHandle,
        out bool isVerticalWheel,
        out bool isHorizontalWheel
    )
    {
        deviceHandle = IntPtr.Zero;
        isVerticalWheel = false;
        isHorizontalWheel = false;

        if (!OperatingSystem.IsWindows() || lParam == IntPtr.Zero)
            return false;

        uint headerSize = (uint)Marshal.SizeOf<RAWINPUTHEADER>();
        uint size = 0;
        if (GetRawInputData(lParam, RID_INPUT, IntPtr.Zero, ref size, headerSize) == unchecked((uint)-1))
            return false;

        int minMouseBytes = (int)headerSize + Marshal.SizeOf<RAWMOUSE>();
        if (size < (uint)minMouseBytes || size > 4096)
            return false;

        Span<byte> buffer = size <= 256 ? stackalloc byte[(int)size] : new byte[(int)size];
        fixed (byte* ptr = buffer)
        {
            uint copied = GetRawInputData(lParam, RID_INPUT, (IntPtr)ptr, ref size, headerSize);
            if (copied == unchecked((uint)-1) || copied < (uint)minMouseBytes)
                return false;
        }

        var header = MemoryMarshal.Read<RAWINPUTHEADER>(buffer);
        if (header.dwType != RIM_TYPEMOUSE)
            return false;

        var mouse = MemoryMarshal.Read<RAWMOUSE>(buffer[(int)headerSize..]);
        isVerticalWheel = (mouse.usButtonFlags & RI_MOUSE_WHEEL) != 0;
        isHorizontalWheel = (mouse.usButtonFlags & RI_MOUSE_HWHEEL) != 0;
        if (!isVerticalWheel && !isHorizontalWheel)
            return false;

        deviceHandle = header.hDevice;
        return true;
    }

    /// <summary>
    /// Resolves effective discrete wheel inversion for a Windows Controller (<c>ProxyWindow</c>) wheel message.
    /// </summary>
    public static MouseWheelInversion GetClientWheelInversion(
        IntPtr recentRawWheelDevice,
        bool hasRecentRawWheelEvent,
        bool isWindowActive,
        bool rawMouseObserverRegistered
    )
    {
        if (!OperatingSystem.IsWindows())
            return MouseWheelInversion.None;

        return GetClientWheelInversionWindows(
            recentRawWheelDevice,
            hasRecentRawWheelEvent,
            isWindowActive,
            rawMouseObserverRegistered
        );
    }

    /// <summary>
    /// Resolves effective discrete wheel inversion for a Windows Host (<c>InputInjector</c>).
    /// </summary>
    public static MouseWheelInversion GetHostWheelInversion(bool runningAsSystem)
    {
        if (!OperatingSystem.IsWindows())
            return MouseWheelInversion.None;

        return GetHostWheelInversionWindows(runningAsSystem);
    }

    [SupportedOSPlatform("windows")]
    private static MouseWheelInversion GetClientWheelInversionWindows(
        IntPtr recentRawWheelDevice,
        bool hasRecentRawWheelEvent,
        bool isWindowActive,
        bool rawMouseObserverRegistered
    )
    {
        lock (CacheLock)
        {
            RefreshSnapshotIfStaleLocked(needSystemUserSidLookup: false);

            if (hasRecentRawWheelEvent)
            {
                // `hDevice == IntPtr.Zero` inside `WM_INPUT` indicates synthesized `SendInput`, which Windows never inverted.
                if (recentRawWheelDevice == IntPtr.Zero)
                    return MouseWheelInversion.None;

                if (!_cachedByDeviceHandle.TryGetValue(recentRawWheelDevice, out var devFlip))
                {
                    devFlip = ProbeSingleRawDeviceFlipFlop(recentRawWheelDevice, out _);
                    _cachedByDeviceHandle[recentRawWheelDevice] = devFlip;
                }

                return ComputeEffectiveInversion(
                    hasSpecificDevice: true,
                    specificDeviceFlipVertical: devFlip.FlipV,
                    specificDeviceFlipHorizontal: devFlip.FlipH,
                    connectedMice: _cachedConnectedMice,
                    fallbackHidCatalog: _cachedHidCatalogFallback,
                    mouhidService: _cachedMouhidService,
                    userReverseWheelDirection: _cachedUserReverseUserMode
                );
            }

            // On laptops with a Windows Precision Touchpad, focused touchpad scroll gestures synthesize `WM_MOUSEWHEEL`
            // via `WM_POINTERWHEEL` without emitting `RIM_TYPEMOUSE` `RI_MOUSE_WHEEL`, and Windows never applies mouse
            // `FlipFlopWheel` / `ReverseMouseWheelDirection` to Precision Touchpads.
            if (isWindowActive && rawMouseObserverRegistered && _cachedHasPrecisionTouchpad)
                return MouseWheelInversion.None;

            return ComputeEffectiveInversion(
                hasSpecificDevice: false,
                specificDeviceFlipVertical: null,
                specificDeviceFlipHorizontal: null,
                connectedMice: _cachedConnectedMice,
                fallbackHidCatalog: _cachedHidCatalogFallback,
                mouhidService: _cachedMouhidService,
                userReverseWheelDirection: _cachedUserReverseUserMode
            );
        }
    }

    [SupportedOSPlatform("windows")]
    private static MouseWheelInversion GetHostWheelInversionWindows(bool runningAsSystem)
    {
        lock (CacheLock)
        {
            RefreshSnapshotIfStaleLocked(needSystemUserSidLookup: runningAsSystem);
            bool userReverse = runningAsSystem ? _cachedUserReverseSystemMode : _cachedUserReverseUserMode;

            return ComputeEffectiveInversion(
                hasSpecificDevice: false,
                specificDeviceFlipVertical: null,
                specificDeviceFlipHorizontal: null,
                connectedMice: _cachedConnectedMice,
                fallbackHidCatalog: _cachedHidCatalogFallback,
                mouhidService: _cachedMouhidService,
                userReverseWheelDirection: userReverse
            );
        }
    }

    [SupportedOSPlatform("windows")]
    private static void RefreshSnapshotIfStaleLocked(bool needSystemUserSidLookup)
    {
        long now = Environment.TickCount64;
        if (_lastSnapshotTickMs != 0 && now - _lastSnapshotTickMs < CacheTtlMs)
        {
            if (needSystemUserSidLookup && !_cachedSystemUserReversePopulated)
            {
                _cachedUserReverseSystemMode = ReadInteractiveUserReverseWheelFromUsersHive();
                _cachedSystemUserReversePopulated = true;
            }
            return;
        }

        _lastSnapshotTickMs = now;
        _cachedUserReverseUserMode = ReadUserReverseWheelFromCurrentUser();
        _cachedSystemUserReversePopulated = needSystemUserSidLookup;
        _cachedUserReverseSystemMode = needSystemUserSidLookup
            ? ReadInteractiveUserReverseWheelFromUsersHive()
            : _cachedUserReverseUserMode;
        _cachedMouhidService = ReadFlipFlopPairFromLocalMachine(MouhidParametersSubKey);

        var byHandle = new Dictionary<IntPtr, (bool? FlipV, bool? FlipH)>();
        var connected = new List<ConnectedMouseWheelConfig>();
        bool hasPtp = false;
        bool anyConnectedHid = false;

        EnumerateConnectedRawInputDevices(byHandle, connected, ref hasPtp, ref anyConnectedHid);

        _cachedByDeviceHandle = byHandle;
        _cachedConnectedMice = connected;
        _cachedHasPrecisionTouchpad = hasPtp;
        _cachedHidCatalogFallback = anyConnectedHid ? (false, false) : ScanHidEnumCatalogForFlipFlop();
    }

    [SupportedOSPlatform("windows")]
    private static void EnumerateConnectedRawInputDevices(
        Dictionary<IntPtr, (bool? FlipV, bool? FlipH)> byHandle,
        List<ConnectedMouseWheelConfig> connected,
        ref bool hasPrecisionTouchpad,
        ref bool anyConnectedHidMouse
    )
    {
        try
        {
            uint cbSize = (uint)Marshal.SizeOf<RAWINPUTDEVICELIST>();
            uint count = 0;
            if (GetRawInputDeviceList(null, ref count, cbSize) == unchecked((uint)-1) || count == 0)
                return;

            var list = new RAWINPUTDEVICELIST[count + 8];
            uint actual = (uint)list.Length;
            uint fetched = GetRawInputDeviceList(list, ref actual, cbSize);
            if (fetched == unchecked((uint)-1))
                return;

            for (uint i = 0; i < fetched && i < list.Length; i++)
            {
                IntPtr hDev = list[i].hDevice;
                if (hDev == IntPtr.Zero)
                    continue;

                if (list[i].dwType == RIM_TYPEMOUSE)
                {
                    var flip = ProbeSingleRawDeviceFlipFlop(hDev, out bool isHid);
                    byHandle[hDev] = flip;
                    connected.Add(new ConnectedMouseWheelConfig(isHid, flip.FlipV, flip.FlipH));
                    if (isHid)
                        anyConnectedHidMouse = true;
                }
                else if (list[i].dwType == RIM_TYPEHID && !hasPrecisionTouchpad)
                {
                    if (IsPrecisionTouchpadHidDevice(hDev))
                        hasPrecisionTouchpad = true;
                }
            }
        }
        catch
        {
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool IsPrecisionTouchpadHidDevice(IntPtr hDevice)
    {
        try
        {
            uint cb = (uint)Marshal.SizeOf<RID_DEVICE_INFO>();
            var info = new RID_DEVICE_INFO { cbSize = cb };
            uint rc = GetRawInputDeviceInfoStruct(hDevice, RIDI_DEVICEINFO, ref info, ref cb);
            if (rc == unchecked((uint)-1) || rc == 0 || info.dwType != RIM_TYPEHID)
                return false;

            return info.U.hid.usUsagePage == HID_USAGE_PAGE_DIGITIZER &&
                   info.U.hid.usUsage == HID_USAGE_DIGITIZER_TOUCH_PAD;
        }
        catch
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static (bool? FlipV, bool? FlipH) ProbeSingleRawDeviceFlipFlop(IntPtr hDevice, out bool isHidBus)
    {
        isHidBus = false;
        string? name = TryGetRawInputDeviceName(hDevice);
        if (!TryParseDeviceParametersSubKey(name, out string subKey, out isHidBus))
            return (null, null);

        return ReadNullableFlipFlopPairFromLocalMachine(subKey);
    }

    [SupportedOSPlatform("windows")]
    private static unsafe string? TryGetRawInputDeviceName(IntPtr hDevice)
    {
        if (hDevice == IntPtr.Zero)
            return null;
        try
        {
            uint charCount = 0;
            if (GetRawInputDeviceInfoName(hDevice, RIDI_DEVICENAME, IntPtr.Zero, ref charCount) == unchecked((uint)-1))
                return null;
            if (charCount == 0 || charCount > 2048)
                return null;

            Span<char> chars = charCount <= 512 ? stackalloc char[(int)charCount] : new char[(int)charCount];
            fixed (char* ptr = chars)
            {
                uint copied = GetRawInputDeviceInfoName(hDevice, RIDI_DEVICENAME, (IntPtr)ptr, ref charCount);
                if (copied == unchecked((uint)-1) || copied == 0)
                    return null;
                int len = (int)Math.Min(copied, (uint)chars.Length);
                return new string(chars[..len]).TrimEnd('\0');
            }
        }
        catch
        {
            return null;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool ReadUserReverseWheelFromCurrentUser()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(MouseControlPanelSubKey, writable: false);
            return ParseRegistryBoolFlag(key?.GetValue(ReverseMouseWheelValueName));
        }
        catch
        {
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool ReadInteractiveUserReverseWheelFromUsersHive()
    {
        try
        {
            string? sid = TryResolveInteractiveSessionUserSid();
            if (!string.IsNullOrEmpty(sid))
            {
                using var key = Registry.Users.OpenSubKey($@"{sid}\{MouseControlPanelSubKey}", writable: false);
                if (key != null)
                    return ParseRegistryBoolFlag(key.GetValue(ReverseMouseWheelValueName));
            }

            foreach (string subName in Registry.Users.GetSubKeyNames())
            {
                if (!subName.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase) ||
                    subName.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                using var key = Registry.Users.OpenSubKey($@"{subName}\{MouseControlPanelSubKey}", writable: false);
                if (ParseRegistryBoolFlag(key?.GetValue(ReverseMouseWheelValueName)))
                    return true;
            }
        }
        catch
        {
        }
        return false;
    }

    [SupportedOSPlatform("windows")]
    private static string? TryResolveInteractiveSessionUserSid()
    {
        IntPtr hwnd = GetShellWindow();
        if (hwnd == IntPtr.Zero)
            hwnd = GetForegroundWindow();
        if (hwnd == IntPtr.Zero)
            return null;

        GetWindowThreadProcessId(hwnd, out uint pid);
        if (pid == 0)
            return null;

        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProc == IntPtr.Zero)
            return null;
        try
        {
            if (!OpenProcessToken(hProc, TOKEN_QUERY, out IntPtr hTok))
                return null;
            try
            {
                GetTokenInformation(hTok, TokenUserClass, IntPtr.Zero, 0, out int needed);
                if (needed <= 0 || needed > 1024)
                    return null;

                IntPtr buf = Marshal.AllocHGlobal(needed);
                try
                {
                    if (!GetTokenInformation(hTok, TokenUserClass, buf, needed, out _))
                        return null;
                    var tokenUser = Marshal.PtrToStructure<TOKEN_USER>(buf);
                    if (tokenUser.User.Sid == IntPtr.Zero)
                        return null;
                    var sid = new SecurityIdentifier(tokenUser.User.Sid);
                    return sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ? null : sid.Value;
                }
                finally
                {
                    Marshal.FreeHGlobal(buf);
                }
            }
            finally
            {
                CloseHandle(hTok);
            }
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(hProc);
        }
    }

    [SupportedOSPlatform("windows")]
    private static (bool FlipV, bool FlipH) ReadFlipFlopPairFromLocalMachine(string subKey)
    {
        var (v, h) = ReadNullableFlipFlopPairFromLocalMachine(subKey);
        return (v ?? false, h ?? false);
    }

    [SupportedOSPlatform("windows")]
    private static (bool? FlipV, bool? FlipH) ReadNullableFlipFlopPairFromLocalMachine(string subKey)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKey, writable: false);
            if (key == null)
                return (null, null);

            object? rawV = key.GetValue(FlipFlopWheelValueName);
            object? rawH = key.GetValue(FlipFlopHScrollValueName);
            return (
                rawV != null ? ParseRegistryBoolFlag(rawV) : null,
                rawH != null ? ParseRegistryBoolFlag(rawH) : null
            );
        }
        catch
        {
            return (null, null);
        }
    }

    [SupportedOSPlatform("windows")]
    private static (bool AnyFlipV, bool AnyFlipH) ScanHidEnumCatalogForFlipFlop()
    {
        bool anyV = false;
        bool anyH = false;
        try
        {
            using var hidRoot = Registry.LocalMachine.OpenSubKey(HidEnumRootSubKey, writable: false);
            if (hidRoot == null)
                return (false, false);

            foreach (string deviceId in hidRoot.GetSubKeyNames())
            {
                using var devKey = hidRoot.OpenSubKey(deviceId, writable: false);
                if (devKey == null)
                    continue;

                foreach (string instanceId in devKey.GetSubKeyNames())
                {
                    using var paramKey = devKey.OpenSubKey($@"{instanceId}\Device Parameters", writable: false);
                    if (paramKey == null)
                        continue;

                    if (!anyV && ParseRegistryBoolFlag(paramKey.GetValue(FlipFlopWheelValueName)))
                        anyV = true;
                    if (!anyH && ParseRegistryBoolFlag(paramKey.GetValue(FlipFlopHScrollValueName)))
                        anyH = true;
                    if (anyV && anyH)
                        return (true, true);
                }
            }
        }
        catch
        {
        }
        return (anyV, anyH);
    }
}
