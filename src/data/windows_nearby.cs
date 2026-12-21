using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using Windows.Devices.Enumeration;
using Windows.Devices.Radios;
using Windows.Devices.WiFi;
using Windows.Devices.WiFiDirect;
using Windows.Foundation;

// Callbacks run on Windows threads, not PowerShell runspaces.
public sealed class NetSentryNearby : IDisposable
{
    private static readonly string[] Protocols = {
        "4c1b1ef8-2f62-4b9f-9bc5-b21ab636138f", "0407d24e-53de-4c9a-9ba1-9ced54641188", "e0cbf06c-cd8b-4647-bb8a-263b43f0f974"
    };
    private static readonly string[] Names = { "WCN", "Wi-Fi Direct", "Bluetooth" };
    private static readonly string[] Properties = {
        "System.Devices.Aep.IsPresent", "System.Devices.Aep.DeviceAddress", "System.Devices.Aep.Manufacturer", "System.Devices.Aep.ModelName",
        "System.Devices.Aep.IsConnected"
    };
    private readonly object gate = new object();
    private readonly DeviceWatcher[] watchers;
    private readonly Action[] cleanup;
    private readonly Dictionary<string, object> sightings = new Dictionary<string, object>();
    private readonly int[] events;
    private readonly List<string> names = new List<string>();
    private readonly List<string> selectors = new List<string>();
    private readonly bool diagnose;
    private bool closing;

    public NetSentryNearby(bool classicBluetooth) : this(classicBluetooth, false) { }

    // diagnose also keeps endpoints which Windows does not confirm present, and adds the selector
    // of the WiFiDirect API, to tell a fault in our query from nothing advertising.
    public NetSentryNearby(bool classicBluetooth, bool diagnose)
    {
        this.diagnose = diagnose;
        // Classic Bluetooth is the last protocol and is only watched when enabled.
        for (int i = 0; i < (classicBluetooth ? Names.Length : Names.Length - 1); i++)
        {
            names.Add(Names[i]);
            selectors.Add("System.Devices.Aep.ProtocolId:=\"{" + Protocols[i] + "}\"");
        }
        if (diagnose)
        {
            try
            {
                selectors.Add(WiFiDirectDevice.GetDeviceSelector(WiFiDirectDeviceSelectorType.AssociationEndpoint));
                names.Add("Wi-Fi Direct (second query)");
            }
            catch { /* No Wi-Fi Direct capable adapter: the report shows the adapters. */ }
        }
        int count = names.Count;
        watchers = new DeviceWatcher[count];
        cleanup = new Action[count];
        events = new int[count];
        StartMissingWatchers();
    }

    public static void ExitWhenParentStops(int parentId)
    {
        var thread = new Thread(() => {
            try { using (var parent = Process.GetProcessById(parentId)) parent.WaitForExit(); }
            catch (ArgumentException) { /* Parent already exited. */ }
            Environment.Exit(0);
        });
        thread.IsBackground = true;
        thread.Start();
    }

    private static bool IsWatching(DeviceWatcher watcher)
    {
        return watcher != null && (watcher.Status == DeviceWatcherStatus.Started ||
                                    watcher.Status == DeviceWatcherStatus.EnumerationCompleted);
    }

    private void StartMissingWatchers()
    {
        for (int i = 0; i < watchers.Length; i++)
        {
            if (IsWatching(watchers[i])) continue;
            try
            {
                if (cleanup[i] != null) cleanup[i]();
                int index = i;
                var records = new Dictionary<string, DeviceInformation>();
                var watcher = DeviceInformation.CreateWatcher(
                    selectors[i], Properties,
                    DeviceInformationKind.AssociationEndpoint);
                TypedEventHandler<DeviceWatcher, DeviceInformation> added = (s, d) => {
                    lock (gate) {
                        if (closing) return;
                        events[index]++;
                        if (records.Count < 4096 || records.ContainsKey(d.Id)) records[d.Id] = d;
                        Observe(index, d);
                    }
                };
                TypedEventHandler<DeviceWatcher, DeviceInformationUpdate> updated = (s, d) => {
                    lock (gate) {
                        if (closing) return;
                        events[index]++;
                        DeviceInformation device;
                        if (!records.TryGetValue(d.Id, out device)) return;
                        device.Update(d);
                        Observe(index, device);
                    }
                };
                TypedEventHandler<DeviceWatcher, DeviceInformationUpdate> removed = (s, d) => {
                    lock (gate) {
                        if (closing) return;
                        events[index]++;
                        records.Remove(d.Id);
                    }
                };
                watcher.Added += added;
                watcher.Updated += updated;
                watcher.Removed += removed;
                cleanup[i] = () => {
                    watcher.Added -= added;
                    watcher.Updated -= updated;
                    watcher.Removed -= removed;
                    if (IsWatching(watcher)) watcher.Stop();
                };
                watchers[i] = watcher;
                watcher.Start();
            }
            catch { /* The next snapshot reports this watcher inactive and retries it. */ }
        }
    }

    private void Observe(int index, DeviceInformation device)
    {
        object present;
        if (!device.Properties.TryGetValue(Properties[0], out present)) present = null;
        if (!diagnose && !(present is bool && (bool)present)) return;
        string key = names[index] + device.Id;
        if (sightings.Count >= 1000 && !sightings.ContainsKey(key)) return;
        sightings[key] = new Dictionary<string, object> {
            {"id", device.Id}, {"source", names[index]}, {"present", present}, {"name", device.Name},
            {"address", Read(device, Properties[1])}, {"manufacturer", Read(device, Properties[2])},
            {"model", Read(device, Properties[3])}, {"paired", device.Pairing.IsPaired},
            {"connected", IsTrue(device, Properties[4])}
        };
    }

    // Drain confirmed sightings without dropping an endpoint which left since the previous snapshot.
    public object NextSnapshot() { return Snapshot(12); }

    public object Snapshot(int seconds)
    {
        Thread.Sleep(seconds * 1000);
        int running = 0;
        var errors = new List<string>();
        var callbacks = new Dictionary<string, int>();
        var rows = new List<object>();
        lock (gate)
        {
            for (int i = 0; i < watchers.Length; i++)
            {
                if (IsWatching(watchers[i])) running++;
                else errors.Add(names[i] + ": watcher stopped or unavailable");
                callbacks[names[i]] = events[i];
                events[i] = 0;
            }
            rows.AddRange(sightings.Values);
            sightings.Clear();
        }
        StartMissingWatchers();
        return new Dictionary<string, object> {
            {"devices", rows}, {"errors", errors}, {"protocols_started", running}, {"events", callbacks}
        };
    }

    public void Dispose()
    {
        lock (gate) { closing = true; }
        foreach (var stop in cleanup)
            if (stop != null) { try { stop(); } catch { } }
    }

    // Airplane mode or a switched-off radio looks exactly like an empty neighbourhood.
    public static object Radios()
    {
        var rows = new List<object>();
        var request = Radio.GetRadiosAsync();
        for (int i = 0; i < 100 && request.Status == AsyncStatus.Started; i++) Thread.Sleep(50);
        if (request.Status == AsyncStatus.Completed)
            foreach (var radio in request.GetResults())
                rows.Add(new Dictionary<string, object> {
                    {"name", radio.Name}, {"kind", radio.Kind.ToString()}, {"state", radio.State.ToString()}
                });
        return rows;
    }

    // Printers and similar devices often run their own network, named DIRECT-..., instead of
    // answering Wi-Fi Direct discovery. Only those names are reported, not the neighbours' networks.
    public static object Networks()
    {
        int heard = 0;
        var direct = new List<object>();
        var find = WiFiAdapter.FindAllAdaptersAsync();
        for (int i = 0; i < 100 && find.Status == AsyncStatus.Started; i++) Thread.Sleep(50);
        foreach (var adapter in find.GetResults())
        {
            var scan = adapter.ScanAsync();
            for (int i = 0; i < 300 && scan.Status == AsyncStatus.Started; i++) Thread.Sleep(50);
            foreach (var network in adapter.NetworkReport.AvailableNetworks)
            {
                heard++;
                if (!network.Ssid.StartsWith("DIRECT-", StringComparison.Ordinal)) continue;
                direct.Add(new Dictionary<string, object> {
                    {"name", network.Ssid}, {"address", network.Bssid},
                    {"signal", network.NetworkRssiInDecibelMilliwatts + " dBm"}
                });
            }
        }
        return new Dictionary<string, object> { {"heard", heard}, {"direct", direct} };
    }

    // Under WSL the parent is a Linux process which Windows cannot see; its pipe closes when it ends.
    public static void ExitWhenInputCloses()
    {
        var thread = new Thread(() => {
            var input = Console.OpenStandardInput();
            var buffer = new byte[64];
            try { while (input.Read(buffer, 0, buffer.Length) > 0) { } }
            catch (System.IO.IOException) { /* A broken pipe also means the parent is gone. */ }
            Environment.Exit(0);
        });
        thread.IsBackground = true;
        thread.Start();
    }

    private static bool IsTrue(DeviceInformation d, string key)
    {
        object value;
        return d.Properties.TryGetValue(key, out value) && value is bool && (bool)value;
    }

    private static string Read(DeviceInformation d, string key)
    {
        object value;
        return d.Properties.TryGetValue(key, out value) && value != null ? value.ToString() : null;
    }
}
