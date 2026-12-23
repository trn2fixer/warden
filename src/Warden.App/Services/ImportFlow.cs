using System.IO;
using System.Text;
using System.Windows;
using Microsoft.Win32;
using Warden.Core;
using Warden.Core.Import;

namespace Warden.App.Services;

/// <summary>
/// Bringing accounts in from another authenticator: pick an export file (or a picture of an export QR code),
/// or read the QR codes that are on screen. Shows what was found, skips what the vault already has, and
/// offers to delete the unencrypted export afterwards.
/// </summary>
public static class ImportFlow
{
    private static readonly string[] ImageExtensions = { ".png", ".jpg", ".jpeg", ".bmp", ".gif" };
    private const long MaxFileBytes = 32 * 1024 * 1024;
    private const string Caption = "Import accounts";

    /// <summary>Asks for a file and imports it. Returns how many accounts were added (the vault is already saved).</summary>
    public static int FromFile(Window owner, VaultSession session)
    {
        using var busy = Ui.Busy();   // a lock request waits until the dialogs below are closed
        var dlg = new OpenFileDialog
        {
            Title = "Import from another authenticator",
            Filter = "Authenticator exports and QR pictures|*.json;*.txt;*.2fas;*.csv;*.png;*.jpg;*.jpeg;*.bmp;*.gif|All files|*.*",
            CheckFileExists = true,
        };
        if (dlg.ShowDialog(owner) != true) return 0;
        var path = dlg.FileName;

        ImportResult result;
        try
        {
            if (new FileInfo(path).Length > MaxFileBytes) { Tell(owner, "That file is too large to be an authenticator export.", MessageBoxImage.Warning); return 0; }

            if (ImageExtensions.Contains(Path.GetExtension(path).ToLowerInvariant()))
            {
                var texts = ScreenQrScanner.DecodeImageFile(path);
                if (texts.Count == 0) { Tell(owner, "No QR code was found in that picture. Use a sharp, uncropped picture of the export code.", MessageBoxImage.Warning); return 0; }
                result = OtpImport.ParseLines(texts);
                if (result.Entries.Count == 0)
                {
                    Tell(owner, result.Problems.Count > 0 ? "The QR code could not be imported: " + result.Problems[0]
                        : "The QR code in that picture is not an authenticator code.", MessageBoxImage.Warning);
                    return 0;
                }
            }
            else
            {
                var text = File.ReadAllText(path, Encoding.UTF8);
                if (!OtpImport.TryParse(text, out result, out var error)) { Tell(owner, error, MessageBoxImage.Warning); return 0; }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException
                                       or OutOfMemoryException or System.Runtime.InteropServices.ExternalException)
        {
            // GDI+ reports an unreadable picture as ArgumentException or OutOfMemoryException.
            Tell(owner, "That file could not be read: " + (ex is OutOfMemoryException or ArgumentException ? "it is not a picture Warden can open." : ex.Message), MessageBoxImage.Warning);
            return 0;
        }
        return Apply(owner, session, result, path);
    }

    /// <summary>
    /// Reads every QR code currently on screen (for example a Google Authenticator export code shown in a photo viewer).
    /// Warden's own windows are moved aside for the capture.
    /// </summary>
    public static int FromScreen(Window owner, VaultSession session)
    {
        using var busy = Ui.Busy();
        IReadOnlyList<string> texts;
        try { texts = ScreenQrScanner.ScanAllScreensWithout(owner, owner.Owner); }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or ArgumentException or System.Runtime.InteropServices.ExternalException)
        {
            Tell(owner, "Screen capture failed: " + ex.Message, MessageBoxImage.Warning);
            return 0;
        }
        finally { owner.Activate(); }

        if (texts.Count == 0)
        {
            Tell(owner, "No QR code was found on screen. Show the export QR code in a window (a photo of the phone screen works), make sure it is fully visible, and try again.", MessageBoxImage.Information);
            return 0;
        }
        var result = OtpImport.ParseLines(texts);
        if (result.Entries.Count == 0)
        {
            Tell(owner, result.Problems.Count > 0 ? "The QR code could not be imported: " + result.Problems[0]
                : "A QR code was found, but it is not an authenticator code.", MessageBoxImage.Warning);
            return 0;
        }
        return Apply(owner, session, result, null);
    }

    /// <summary>
    /// Shows what was found and, if the user agrees, adds the new accounts and saves the vault.
    /// <paramref name="exportFile"/> is the unencrypted file the accounts came from, if any; the user is offered to delete it.
    /// </summary>
    public static int Apply(Window owner, VaultSession session, ImportResult result, string? exportFile = null)
    {
        using var busy = Ui.Busy();
        var (fresh, duplicates) = OtpImport.WithoutDuplicates(session.Data.Entries, result.Entries);
        // Entries we are not keeping still hold secrets; zero them.
        foreach (var e in result.Entries) if (!fresh.Contains(e)) e.Wipe();

        var details = new StringBuilder();
        if (result.Problems.Count > 0)
        {
            details.Append($"\n\nSkipped ({result.Problems.Count}):");
            foreach (var p in result.Problems.Take(6)) details.Append("\n  • ").Append(p);
            if (result.Problems.Count > 6) details.Append($"\n  • and {result.Problems.Count - 6} more");
        }
        if (result.Note is not null) details.Append("\n\n").Append(result.Note);

        if (fresh.Count == 0)
        {
            Tell(owner, $"Nothing new to import: {Count(result.Entries.Count)} from {result.Source} {(result.Entries.Count == 1 ? "is" : "are")} already in Warden.{details}", MessageBoxImage.Information);
            return 0;
        }

        var summary = $"Found {Count(result.Entries.Count)} from {result.Source}."
                      + $"\n\n  • {fresh.Count} new"
                      + (duplicates > 0 ? $"\n  • {duplicates} already in Warden or listed twice (skipped)" : string.Empty)
                      + details
                      + $"\n\nImport {Count(fresh.Count)}?";
        if (Ui.Ask(owner, summary, Caption, MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.Yes) != MessageBoxResult.Yes
            || !session.IsUnlocked)
        {
            foreach (var e in fresh) e.Wipe();
            return 0;
        }

        session.Data.Entries.AddRange(fresh);
        session.Save();

        if (exportFile is not null && File.Exists(exportFile))
        {
            bool complete = result.Problems.Count == 0 && result.Note is null;
            var question = $"Imported {Count(fresh.Count)}.\n\nThe file you imported still holds your secret keys unencrypted:\n{exportFile}\n\n"
                           + (complete ? "Delete it now?" : "Some accounts were not imported, so you may still need it. Delete it anyway?")
                           + "\n\n(If it was synced to a cloud drive or sits in a Downloads folder on your phone, remove it there too.)";
            var answer = Ui.Ask(owner, question, Caption, MessageBoxButton.YesNo, MessageBoxImage.Warning, complete ? MessageBoxResult.Yes : MessageBoxResult.No);
            if (answer == MessageBoxResult.Yes)
            {
                try { File.Delete(exportFile); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Tell(owner, "The file could not be deleted: " + ex.Message + "\n\nDelete it yourself.", MessageBoxImage.Warning);
                }
            }
        }
        else if (result.Note is not null)
        {
            Tell(owner, $"Imported {Count(fresh.Count)}.\n\n{result.Note}", MessageBoxImage.Information);
        }
        return fresh.Count;
    }

    private static string Count(int n) => n == 1 ? "1 account" : $"{n} accounts";

    private static void Tell(Window owner, string text, MessageBoxImage icon)
        => Ui.Ask(owner, text, Caption, MessageBoxButton.OK, icon, MessageBoxResult.OK);
}
