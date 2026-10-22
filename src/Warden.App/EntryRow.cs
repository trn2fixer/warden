using System.ComponentModel;
using System.Runtime.CompilerServices;
using Warden.Core;

namespace Warden.App;

/// <summary>Row view-model: the entry plus its live code and countdown.</summary>
public sealed class EntryRow : INotifyPropertyChanged
{
    private long _lastCounter = long.MinValue;
    private string _code = string.Empty;
    private int _remaining;
    private double _progress;
    private bool _justCopied;

    public OtpEntry Entry { get; }

    public EntryRow(OtpEntry entry)
    {
        Entry = entry;
        Tick(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
    }

    public string Title => string.IsNullOrWhiteSpace(Entry.Issuer) ? Entry.Label : Entry.Issuer;
    public string Subtitle => string.IsNullOrWhiteSpace(Entry.Issuer) ? string.Empty : Entry.Label;
    public bool IsHotp => Entry.Type == OtpType.Hotp;
    public bool IsTotp => Entry.Type == OtpType.Totp;

    public string Code { get => _code; private set => Set(ref _code, value); }
    public int Remaining { get => _remaining; private set => Set(ref _remaining, value); }
    /// <summary>1.0 = fresh code, 0.0 = about to roll over.</summary>
    public double Progress { get => _progress; private set => Set(ref _progress, value); }
    public bool IsExpiring => IsTotp && Remaining <= 5;
    public bool JustCopied { get => _justCopied; set { Set(ref _justCopied, value); } }

    public string RawCode { get; private set; } = string.Empty;

    public void Tick(long unixSeconds)
    {
        if (Entry.Secret.Length == 0) return;  // wiped (locked) or tombstone
        if (IsHotp)
        {
            if (_lastCounter != Entry.Counter)
            {
                RawCode = Entry.CurrentCode(unixSeconds);
                Code = Totp.Group(RawCode);
                _lastCounter = Entry.Counter;
            }
            return;
        }

        long counter = unixSeconds / Entry.Period;
        if (counter != _lastCounter)
        {
            RawCode = Entry.CurrentCode(unixSeconds);
            Code = Totp.Group(RawCode);
            _lastCounter = counter;
        }
        Remaining = Totp.SecondsRemaining(unixSeconds, Entry.Period);
        Progress = Remaining / (double)Entry.Period;
        OnPropertyChanged(nameof(IsExpiring));
    }

    /// <summary>Call after the entry was edited so the title/code refresh.</summary>
    public void Refresh()
    {
        _lastCounter = long.MinValue;
        Tick(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(Subtitle));
        OnPropertyChanged(nameof(IsHotp));
        OnPropertyChanged(nameof(IsTotp));
    }

    public bool Matches(string filter)
        => string.IsNullOrWhiteSpace(filter)
           || Entry.Issuer.Contains(filter, StringComparison.OrdinalIgnoreCase)
           || Entry.Label.Contains(filter, StringComparison.OrdinalIgnoreCase);

    public event PropertyChangedEventHandler? PropertyChanged;
    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        OnPropertyChanged(name);
    }
    private void OnPropertyChanged(string? name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
