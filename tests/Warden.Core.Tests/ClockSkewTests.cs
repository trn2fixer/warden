using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Warden.Core.Sync;
using Xunit;

namespace Warden.Core.Tests;

/// <summary>
/// The sync client reads the server's Date header to notice a wrong PC clock (time-based codes depend on it).
/// These tests talk to a one-shot fake server on localhost whose clock is deliberately off.
/// They share a collection with the live sync tests because the measured skew is a static value.
/// </summary>
[Collection("device-sync-client")]
public class ClockSkewTests
{
    /// <summary>Answers exactly one request with the given status and a Date header shifted by <paramref name="serverClock"/>.</summary>
    private static async Task<SyncException> CallServerWhoseClockIs(TimeSpan serverClock, int status)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serve = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            var buffer = new byte[64 * 1024];
            int total = 0, headerEnd = -1;
            while (headerEnd < 0 && total < buffer.Length)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(total));
                if (n == 0) break;
                total += n;
                headerEnd = Encoding.ASCII.GetString(buffer, 0, total).IndexOf("\r\n\r\n", StringComparison.Ordinal);
            }
            var head = Encoding.ASCII.GetString(buffer, 0, Math.Max(0, headerEnd));
            var length = Regex.Match(head, @"Content-Length:\s*(\d+)", RegexOptions.IgnoreCase);
            int bodyLength = length.Success ? int.Parse(length.Groups[1].Value) : 0;
            while (headerEnd >= 0 && total < headerEnd + 4 + bodyLength && total < buffer.Length)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(total));
                if (n == 0) break;
                total += n;
            }
            var date = (DateTimeOffset.UtcNow + serverClock).ToString("r");
            var reply = $"HTTP/1.1 {status} Test\r\nDate: {date}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}";
            await stream.WriteAsync(Encoding.ASCII.GetBytes(reply));
        });
        try
        {
            using var device = DeviceIdentity.Generate("Clock-Test");
            var client = new DeviceSyncClient($"http://localhost:{port}");
            return await Assert.ThrowsAsync<SyncException>(() => client.StartPairingAsync(device));
        }
        finally
        {
            await Task.WhenAny(serve, Task.Delay(TimeSpan.FromSeconds(10)));
            listener.Stop();
        }
    }

    [Fact]
    public async Task Skew_Is_Measured_From_The_Date_Header()
    {
        // The server's clock is 90 s behind, so this PC looks 90 s fast.
        await CallServerWhoseClockIs(TimeSpan.FromSeconds(-90), 404);
        Assert.NotNull(DeviceSyncClient.LastClockSkew);
        Assert.InRange(DeviceSyncClient.LastClockSkew!.Value.TotalSeconds, 85, 110);

        await CallServerWhoseClockIs(TimeSpan.FromSeconds(120), 404);
        Assert.InRange(DeviceSyncClient.LastClockSkew!.Value.TotalSeconds, -125, -100);
    }

    [Fact]
    public async Task Rejected_Request_Blames_The_Clock_Only_When_It_Is_Off()
    {
        var off = await CallServerWhoseClockIs(TimeSpan.FromMinutes(10), 401);
        Assert.Equal(HttpStatusCode.Unauthorized, off.Status);
        Assert.Contains("clock is off by about 10 minutes", off.Message);

        var fine = await CallServerWhoseClockIs(TimeSpan.Zero, 401);
        Assert.Contains("signature", fine.Message);
        Assert.DoesNotContain("minutes", fine.Message);
    }

    [Theory]
    [InlineData(45, "45 seconds")]
    [InlineData(-45, "45 seconds")]
    [InlineData(180, "3 minutes")]
    [InlineData(-3 * 3600, "3 hours")]
    public void Skew_Is_Described_In_Plain_Units(int seconds, string expected)
        => Assert.Equal(expected, DeviceSyncClient.DescribeSkew(TimeSpan.FromSeconds(seconds)));
}
