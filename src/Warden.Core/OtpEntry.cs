using System.Security.Cryptography;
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

    [JsonIgnore]
    public string DisplayName => string.IsNullOrWhiteSpace(Issuer) ? Label
        : string.IsNullOrWhiteSpace(Label) ? Issuer : $"{Issuer} ({Label})";

    public void Touch() => UpdatedAt = Math.Max(UpdatedAt + 1, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());

    public string CurrentCode(long unixSeconds) => Type == OtpType.Hotp
        ? Totp.Hotp(Secret, Counter, Digits, Algorithm)
        : Totp.Compute(Secret, unixSeconds, Digits, Period, Algorithm);

    public OtpEntry Clone() => new()
    {
        Id = Id, Issuer = Issuer, Label = Label, Secret = (byte[])Secret.Clone(), Type = Type,
        Algorithm = Algorithm, Digits = Digits, Period = Period, Counter = Counter,
        CreatedAt = CreatedAt, UpdatedAt = UpdatedAt, Deleted = Deleted,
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
}
