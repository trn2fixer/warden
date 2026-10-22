using System.Text;
using Warden.Core;
using Xunit;

namespace Warden.Core.Tests;

public class TotpTests
{
    // RFC 6238 Appendix B test secrets: ASCII "12345678901234567890" repeated to the hash block size.
    private static readonly byte[] Seed20 = Encoding.ASCII.GetBytes("12345678901234567890");
    private static readonly byte[] Seed32 = Encoding.ASCII.GetBytes("12345678901234567890123456789012");
    private static readonly byte[] Seed64 = Encoding.ASCII.GetBytes("1234567890123456789012345678901234567890123456789012345678901234");

    [Theory]
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1111111111L, "14050471")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    [InlineData(20000000000L, "65353130")]
    public void Rfc6238_Sha1(long time, string expected)
        => Assert.Equal(expected, Totp.Compute(Seed20, time, 8, 30, OtpAlgorithm.Sha1));

    [Theory]
    [InlineData(59L, "46119246")]
    [InlineData(1111111109L, "68084774")]
    [InlineData(1111111111L, "67062674")]
    [InlineData(1234567890L, "91819424")]
    [InlineData(2000000000L, "90698825")]
    [InlineData(20000000000L, "77737706")]
    public void Rfc6238_Sha256(long time, string expected)
        => Assert.Equal(expected, Totp.Compute(Seed32, time, 8, 30, OtpAlgorithm.Sha256));

    [Theory]
    [InlineData(59L, "90693936")]
    [InlineData(1111111109L, "25091201")]
    [InlineData(1111111111L, "99943326")]
    [InlineData(1234567890L, "93441116")]
    [InlineData(2000000000L, "38618901")]
    [InlineData(20000000000L, "47863826")]
    public void Rfc6238_Sha512(long time, string expected)
        => Assert.Equal(expected, Totp.Compute(Seed64, time, 8, 30, OtpAlgorithm.Sha512));

    // RFC 4226 Appendix D: HOTP with the 20-byte ASCII secret, counters 0..9.
    [Theory]
    [InlineData(0, "755224")]
    [InlineData(1, "287082")]
    [InlineData(2, "359152")]
    [InlineData(3, "969429")]
    [InlineData(4, "338314")]
    [InlineData(5, "254676")]
    [InlineData(6, "287922")]
    [InlineData(7, "162583")]
    [InlineData(8, "399871")]
    [InlineData(9, "520489")]
    public void Rfc4226_Hotp(long counter, string expected)
        => Assert.Equal(expected, Totp.Hotp(Seed20, counter, 6, OtpAlgorithm.Sha1));

    [Fact]
    public void SecondsRemaining_CountsDownToPeriod()
    {
        Assert.Equal(30, Totp.SecondsRemaining(0));
        Assert.Equal(1, Totp.SecondsRemaining(29));
        Assert.Equal(30, Totp.SecondsRemaining(30));
        Assert.Equal(15, Totp.SecondsRemaining(45));
    }

    [Fact]
    public void Group_SplitsInHalf()
    {
        Assert.Equal("123 456", Totp.Group("123456"));
        Assert.Equal("1234 5678", Totp.Group("12345678"));
    }
}

public class Base32Tests
{
    [Theory]
    [InlineData("", "")]
    [InlineData("f", "MY")]
    [InlineData("fo", "MZXQ")]
    [InlineData("foo", "MZXW6")]
    [InlineData("foob", "MZXW6YQ")]
    [InlineData("fooba", "MZXW6YTB")]
    [InlineData("foobar", "MZXW6YTBOI")]
    public void Rfc4648_Vectors(string ascii, string base32)
    {
        var bytes = Encoding.ASCII.GetBytes(ascii);
        Assert.Equal(base32, Base32.Encode(bytes));
        Assert.Equal(bytes, Base32.Decode(base32));
        Assert.Equal(bytes, Base32.Decode(base32 + new string('=', (8 - base32.Length % 8) % 8)));
    }

    [Fact]
    public void Decode_TolerantOfSpacesHyphensCase()
    {
        var expected = Base32.Decode("JBSWY3DPEHPK3PXP");
        Assert.Equal(expected, Base32.Decode("jbsw y3dp-ehpk 3pxp"));
    }

    [Fact]
    public void Decode_RejectsGarbage()
    {
        Assert.False(Base32.TryDecode("MZXW6YTB!", out _));
    }
}

public class OtpAuthUriTests
{
    [Fact]
    public void Parses_Standard_Google_Style_Uri()
    {
        var ok = OtpAuthUri.TryParse("otpauth://totp/GitHub:trn2fixer?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30", out var e, out var err);
        Assert.True(ok, err);
        Assert.Equal("GitHub", e.Issuer);
        Assert.Equal("trn2fixer", e.Label);
        Assert.Equal(Base32.Decode("JBSWY3DPEHPK3PXP"), e.Secret);
        Assert.Equal(OtpType.Totp, e.Type);
        Assert.Equal(6, e.Digits);
        Assert.Equal(30, e.Period);
    }

    [Fact]
    public void Parses_Encoded_Label_And_Issuer_Param_Wins()
    {
        var ok = OtpAuthUri.TryParse("otpauth://totp/Old%20Name:me%40mail.com?secret=JBSWY3DPEHPK3PXP&issuer=New%20Name&digits=8&period=60&algorithm=SHA256", out var e, out var err);
        Assert.True(ok, err);
        Assert.Equal("New Name", e.Issuer);
        Assert.Equal("me@mail.com", e.Label);
        Assert.Equal(8, e.Digits);
        Assert.Equal(60, e.Period);
        Assert.Equal(OtpAlgorithm.Sha256, e.Algorithm);
    }

    [Fact]
    public void Rejects_Bad_Input()
    {
        Assert.False(OtpAuthUri.TryParse("https://example.com", out _, out _));
        Assert.False(OtpAuthUri.TryParse("otpauth://totp/x?secret=", out _, out _));
        Assert.False(OtpAuthUri.TryParse("otpauth://ocra/x?secret=JBSWY3DP", out _, out _));
        Assert.False(OtpAuthUri.TryParse("otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5", out _, out _));
    }

    [Fact]
    public void Build_RoundTrips()
    {
        var entry = new OtpEntry { Issuer = "Ac me", Label = "a:b@c", Secret = Base32.Decode("JBSWY3DPEHPK3PXP"), Digits = 8, Period = 60, Algorithm = OtpAlgorithm.Sha512 };
        var ok = OtpAuthUri.TryParse(OtpAuthUri.Build(entry), out var back, out var err);
        Assert.True(ok, err);
        Assert.Equal(entry.Issuer, back.Issuer);
        Assert.Equal(entry.Label, back.Label);
        Assert.Equal(entry.Secret, back.Secret);
        Assert.Equal(entry.Digits, back.Digits);
        Assert.Equal(entry.Period, back.Period);
        Assert.Equal(entry.Algorithm, back.Algorithm);
    }
}
