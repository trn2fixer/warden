using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Media;
using Warden.Core;

namespace Warden.App;

/// <summary>Row view-model: the entry plus its live code and countdown.</summary>
public sealed class EntryRow : INotifyPropertyChanged
{
    // Avatar colours: muted, distinct, readable with white text.
    private static readonly Color[] Palette =
    {
        Color.FromRgb(0x6F, 0x7B, 0xFF), Color.FromRgb(0x2B, 0xB5, 0xA0), Color.FromRgb(0xE0, 0x6C, 0x9F), Color.FromRgb(0xF5, 0xA5, 0x24),
        Color.FromRgb(0x3F, 0xA9, 0xF5), Color.FromRgb(0x9B, 0x6B, 0xFF), Color.FromRgb(0x4C, 0xC9, 0x6A), Color.FromRgb(0xFF, 0x7A, 0x59),
    };

    private long _lastCounter = long.MinValue;
    private string _code = string.Empty;
    private int _remaining;
    private double _progress;
    private bool _justCopied;

    public OtpEntry Entry { get; }

    public EntryRow(OtpEntry entry)
    {
        Entry = entry;
        AvatarBrush = MakeAvatarBrush(Title);
        Tick(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
    }

    public string Title => string.IsNullOrWhiteSpace(Entry.Issuer) ? Entry.Label : Entry.Issuer;
    public string Subtitle => string.IsNullOrWhiteSpace(Entry.Issuer) ? (Entry.Type == OtpType.Hotp ? "Counter-based" : string.Empty) : Entry.Label;
    public string Initial => Title.Length == 0 ? "?" : Title.Substring(0, 1).ToUpperInvariant();
    public Brush AvatarBrush { get; private set; }
    public bool IsHotp => Entry.Type == OtpType.Hotp;
    public bool IsTotp => Entry.Type == OtpType.Totp;

    public string Code { get => _code; private set => Set(ref _code, value); }
    public int Remaining { get => _remaining; private set { if (Set(ref _remaining, value)) OnPropertyChanged(nameof(RemainingText)); } }
    public string RemainingText => Remaining.ToString();
    /// <summary>1.0 = fresh code, 0.0 = about to roll over.</summary>
    public double Progress { get => _progress; private set => Set(ref _progress, value); }
    public bool IsExpiring => IsTotp && Remaining <= 5;
    public bool JustCopied { get => _justCopied; set => Set(ref _justCopied, value); }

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
        bool wasExpiring = IsExpiring;
        Remaining = Totp.SecondsRemaining(unixSeconds, Entry.Period);
        Progress = Remaining / (double)Entry.Period;
        if (wasExpiring != IsExpiring) OnPropertyChanged(nameof(IsExpiring));
    }

    /// <summary>Call after the entry was edited so the title/code refresh.</summary>
    public void Refresh()
    {
        _lastCounter = long.MinValue;
        AvatarBrush = MakeAvatarBrush(Title);
        Tick(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        foreach (var name in new[] { nameof(Title), nameof(Subtitle), nameof(Initial), nameof(AvatarBrush), nameof(IsHotp), nameof(IsTotp), nameof(IsExpiring) })
            OnPropertyChanged(name);
    }

    public bool Matches(string filter)
        => string.IsNullOrWhiteSpace(filter)
           || Entry.Issuer.Contains(filter, StringComparison.OrdinalIgnoreCase)
           || Entry.Label.Contains(filter, StringComparison.OrdinalIgnoreCase);

    private static Brush MakeAvatarBrush(string title)
    {
        // Stable colour per name (not per secret, which must never influence anything visible).
        uint hash = 2166136261;
        foreach (var ch in title.ToUpperInvariant()) hash = (hash ^ ch) * 16777619;
        var brush = new SolidColorBrush(Palette[hash % (uint)Palette.Length]);
        brush.Freeze();
        return brush;
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    private bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnPropertyChanged(name);
        return true;
    }
    private void OnPropertyChanged(string? name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
