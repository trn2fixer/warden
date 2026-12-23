using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Warden.Core;

/// <summary>
/// One account in the vault. Secret is kept as raw bytes (not Base32 text) so it can be zeroed.
/// UpdatedAt drives sync merges (last write wins per entry); Deleted is a tombstone so a delete
/// on one machine is not resurrected by a stale copy on another.
/// </summary>
public sealed class OtpEntry
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Issuer { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public byte[] Secret { get; set; } = Array.Empty<byte>();
    public OtpType Type { get; set; } = OtpType.Totp;
    public OtpAlgorithm Algorithm { get; set; } = OtpAlgorithm.Sha1;
    public int Digits { get; set; } = Totp.DefaultDigits;
    public int Period { get; set; } = Totp.DefaultPeriod;
    /// <summary>HOTP only. Incremented each time a code is generated.</summary>
    public long Counter { get; set; }
    public long CreatedAt { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    public long UpdatedAt { get; set; } = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    public bool Deleted { get; set; }
    /// <summary>Pinned accounts are listed first.</summary>
    public bool Pinned { get; set; }

    /// <summary>
    /// Fields written by a newer Warden that this version does not know. They are kept and written back
    /// unchanged, so an older PC in a sync group does not strip what a newer PC added.
    /// </summary>
    [JsonExtensionData]
    public Dictionary<string, JsonElement>? Extra { get; set; }

    [JsonIgnore]
    public string DisplayName => string.IsNullOrWhiteSpace(Issuer) ? Label
        : string.IsNullOrWhiteSpace(Label) ? Issuer : $"{Issuer} ({Label})";

    /// <summary>True for codes that change with the clock (TOTP and Steam Guard); false for counter-based HOTP.</summary>
    [JsonIgnore]
    public bool IsTimeBased => Type != OtpType.Hotp;

    /// <summary>Seconds one code stays valid. Steam Guard is always 30 whatever the stored value says.</summary>
    [JsonIgnore]
    public int EffectivePeriod => Type == OtpType.Steam ? Totp.SteamPeriod : Period;

    public void Touch() => UpdatedAt = Math.Max(UpdatedAt + 1, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

    public string CurrentCode(long unixSeconds) => Type switch
    {
        OtpType.Hotp => Totp.Hotp(Secret, Counter, Digits, Algorithm),
        OtpType.Steam => Totp.Steam(Secret, unixSeconds),
        _ => Totp.Compute(Secret, unixSeconds, Digits, Period, Algorithm),
    };

    public OtpEntry Clone() => new()
    {
        Id = Id, Issuer = Issuer, Label = Label, Secret = (byte[])Secret.Clone(), Type = Type,
        Algorithm = Algorithm, Digits = Digits, Period = Period, Counter = Counter,
        CreatedAt = CreatedAt, UpdatedAt = UpdatedAt, Deleted = Deleted, Pinned = Pinned,
        Extra = Extra is null ? null : new Dictionary<string, JsonElement>(Extra),
    };

    /// <summary>Overwrites the secret in memory. Call when locking the vault.</summary>
    public void Wipe()
    {
        CryptographicOperations.ZeroMemory(Secret);
        Secret = Array.Empty<byte>();
    }

    public void Validate()
    {
        if (Secret.Length == 0) throw new InvalidOperationException("Secret is empty.");
        if (Digits is < 4 or > 10) throw new InvalidOperationException("Digits must be between 4 and 10.");
        if (Period is < 5 or > 300) throw new InvalidOperationException("Period must be between 5 and 300 seconds.");
        if (string.IsNullOrWhiteSpace(Issuer) && string.IsNullOrWhiteSpace(Label))
            throw new InvalidOperationException("Give the entry an issuer or an account name.");
    }

    /// <summary>Same secret and same kind of code: the two entries produce identical codes.</summary>
    public bool SameCodesAs(OtpEntry other)
        => Type == other.Type
           && Secret.Length > 0
           && CryptographicOperations.FixedTimeEquals(Secret, other.Secret)
           && (Type == OtpType.Steam || (Algorithm == other.Algorithm && Digits == other.Digits
                                         && (Type == OtpType.Hotp || Period == other.Period)));
}
