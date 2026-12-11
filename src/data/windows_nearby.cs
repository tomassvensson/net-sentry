using System;
using System.Collections.Generic;
using System.Threading;
using Windows.Devices.Enumeration;
using Windows.Foundation;

// DeviceWatcher callbacks run on Windows threads, not PowerShell runspaces.
public static class NetSentryNearby
{
    public static object Discover()
    {
        var records = new Dictionary<string, DeviceInformation>();
        var sources = new Dictionary<string, string>();
        var cleanup = new List<Action>();
        var watchers = new Dictionary<string, DeviceWatcher>();
        var errors = new List<string>();
        var gate = new object();
        bool closing = false;
        string[] protocols = { "4c1b1ef8-2f62-4b9f-9bc5-b21ab636138f", "0407d24e-53de-4c9a-9ba1-9ced54641188", "e0cbf06c-cd8b-4647-bb8a-263b43f0f974" };
        string[] names = { "WCN", "Wi-Fi Direct", "Bluetooth" };
        string[] props = { "System.Devices.Aep.IsPresent", "System.Devices.Aep.DeviceAddress", "System.Devices.Aep.Manufacturer", "System.Devices.Aep.ModelName" };
        int started = 0;
        for (int i = 0; i < protocols.Length; i++)
        {
            string source = names[i];
            DeviceWatcher watcher = null;
            try
            {
                watcher = DeviceInformation.CreateWatcher("System.Devices.Aep.ProtocolId:=\"{" + protocols[i] + "}\"", props, DeviceInformationKind.AssociationEndpoint);
                TypedEventHandler<DeviceWatcher, DeviceInformation> added = (s, d) => {
                    lock (gate) { if (!closing) { records[source + d.Id] = d; sources[source + d.Id] = source; } }
                };
                TypedEventHandler<DeviceWatcher, DeviceInformationUpdate> updated = (s, d) => {
                    lock (gate) { DeviceInformation item; if (!closing && records.TryGetValue(source + d.Id, out item)) item.Update(d); }
                };
                TypedEventHandler<DeviceWatcher, DeviceInformationUpdate> removed = (s, d) => {
                    lock (gate) { if (!closing) records.Remove(source + d.Id); }
                };
                watcher.Added += added;
                watcher.Updated += updated;
                watcher.Removed += removed;
                var active = watcher;
                cleanup.Add(() => {
                    try { if (active.Status == DeviceWatcherStatus.Started || active.Status == DeviceWatcherStatus.EnumerationCompleted) active.Stop(); }
                    finally { active.Added -= added; active.Updated -= updated; active.Removed -= removed; }
                });
                watcher.Start();
                watchers[source] = watcher;
                started++;
            }
            catch { errors.Add(source + ": discovery unavailable"); }
        }
        Thread.Sleep(12000);
        foreach (var pair in watchers) { if (pair.Value.Status == DeviceWatcherStatus.Aborted) errors.Add(pair.Key + ": discovery aborted"); }
        var rows = new List<object>();
        lock (gate)
        {
            closing = true;
            foreach (var pair in records)
            {
                var d = pair.Value;
                object present;
                // Cached paired endpoints without current presence are not sightings.
                if (!d.Properties.TryGetValue("System.Devices.Aep.IsPresent", out present) || !(present is bool) || !(bool)present) continue;
                rows.Add(new Dictionary<string, object> {
                    {"id", d.Id}, {"source", sources[pair.Key]}, {"present", true}, {"name", d.Name},
                    {"address", Read(d, "System.Devices.Aep.DeviceAddress")},
                    {"manufacturer", Read(d, "System.Devices.Aep.Manufacturer")},
                    {"model", Read(d, "System.Devices.Aep.ModelName")}
                });
                if (rows.Count >= 1000) break;
            }
        }
        foreach (var stop in cleanup) { try { stop(); } catch { errors.Add("Discovery watcher cleanup failed"); } }
        return new Dictionary<string, object> { {"devices", rows}, {"errors", errors}, {"protocols_started", started} };
    }
    private static string Read(DeviceInformation d, string key)
    {
        object value;
        return d.Properties.TryGetValue(key, out value) && value != null ? value.ToString() : null;
    }
}
