using System.Text.Json;
using System.Text.Json.Serialization;

namespace Warden.Core;

/// <summary>Everything that lives inside the encrypted vault.</summary>
public sealed class VaultData
{
    public int Schema { get; set; } = 1;
    public List<OtpEntry> Entries { get; set; } = new();
    public AppSettings Settings { get; set; } = new();
    /// <summary>Null until the user connects this vault to a sync account (legacy single-key sync).</summary>
    public SyncSettings? Sync { get; set; }
    /// <summary>Device-trust sync (per-device keys, pairing, rotation). Replaces <see cref="Sync"/>.</summary>
    public Warden.Core.Sync.DeviceSyncSettings? DeviceSync { get; set; }

    public IEnumerable<OtpEntry> LiveEntries => Entries.Where(e => !e.Deleted);

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
    };

    public byte[] ToJsonBytes() => JsonSerializer.SerializeToUtf8Bytes(this, JsonOptions);

    public static VaultData FromJsonBytes(ReadOnlySpan<byte> json)
        => JsonSerializer.Deserialize<VaultData>(json, JsonOptions) ?? throw new VaultDecryptException("Vault is empty.");

    public void WipeSecrets()
    {
        foreach (var e in Entries) e.Wipe();
        Entries.Clear();
        Sync?.Wipe();
        DeviceSync?.Wipe();
    }
}

public sealed class AppSettings
{
    /// <summary>0 = never.</summary>
    public int AutoLockMinutes { get; set; } = 5;
    /// <summary>0 = leave the code on the clipboard.</summary>
    public int ClipboardClearSeconds { get; set; } = 20;
    public bool LockOnWindowsLock { get; set; } = true;
    /// <summary>Show dots instead of codes until a row is clicked (the click still copies the code).</summary>
    public bool HideCodes { get; set; }
    /// <summary>Keep Warden's windows out of screenshots, screen recordings and screen sharing.</summary>
    public bool BlockScreenCapture { get; set; } = true;
}

public sealed class SyncSettings
{
    /// <summary>The 20-byte account key. Everything (ID, encryption key, signing key) is derived from it.</summary>
    public byte[] AccountKey { get; set; } = Array.Empty<byte>();
    public string ServerUrl { get; set; } = string.Empty;
    /// <summary>Highest server version this device has seen. Used to detect a server replaying old data.</summary>
    public long LastVersion { get; set; }
    public long LastSyncAt { get; set; }

    public void Wipe()
    {
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(AccountKey);
        AccountKey = Array.Empty<byte>();
    }
}
