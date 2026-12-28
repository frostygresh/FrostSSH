using FrostSSH.Core.Models;
using FrostSSH.Core.Services;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.UI;

namespace FrostSSH.Services;

/// <summary>
/// Centralized WinUI 3 <see cref="ContentDialog"/>, clipboard, and formatting helpers.
/// Serializes modal dialogs to avoid WinUI's single-active-dialog restriction and resolves a fallback <see cref="XamlRoot"/>.
/// </summary>
public static class DialogHelper
{
    // WinUI 3 throws COMException if two ContentDialogs attempt to open concurrently.
    private static readonly SemaphoreSlim DialogLock = new(1, 1);

    /// <summary>Returns <paramref name="candidate"/> if non-null, otherwise falls back to the main window's root <see cref="XamlRoot"/>.</summary>
    public static XamlRoot? ResolveXamlRoot(XamlRoot? candidate) =>
        candidate ?? AppServices.Instance.MainWindow?.Content?.XamlRoot;

    private static async Task<ContentDialogResult> ShowSafeAsync(ContentDialog dialog)
    {
        await DialogLock.WaitAsync();
        try
        {
            return await dialog.ShowAsync();
        }
        finally
        {
            DialogLock.Release();
        }
    }
    /// <summary>Copies plain text to the Windows clipboard.</summary>
    public static void CopyToClipboard(string text)
    {
        var dp = new DataPackage();
        dp.SetText(text);
        Clipboard.SetContent(dp);
    }

    /// <summary>Reads plain text from the Windows clipboard, or returns <see langword="null"/> if none is present.</summary>
    public static async Task<string?> GetClipboardTextAsync()
    {
        DataPackageView view = Clipboard.GetContent();
        if (view.Contains(StandardDataFormats.Text))
        {
            return await view.GetTextAsync();
        }

        return null;
    }

    /// <summary>Displays a modal informational message dialog.</summary>
    public static async Task ShowMessageAsync(XamlRoot? xamlRoot, string title, string message)
    {
        XamlRoot? resolved = ResolveXamlRoot(xamlRoot);
        if (resolved is null)
        {
            return;
        }

        var dialog = new ContentDialog
        {
            XamlRoot = resolved,
            Title = title,
            Content = new TextBlock
            {
                Text = message,
                TextWrapping = TextWrapping.WrapWholeWords
            },
            CloseButtonText = "OK",
            DefaultButton = ContentDialogButton.Close
        };

        await ShowSafeAsync(dialog);
    }

    /// <summary>Displays a modal confirmation dialog and returns <see langword="true"/> if the user selects the primary button.</summary>
    public static async Task<bool> ConfirmAsync(
        XamlRoot? xamlRoot,
        string title,
        string message,
        string primaryText = "Confirm")
    {
        XamlRoot? resolved = ResolveXamlRoot(xamlRoot);
        if (resolved is null)
        {
            return false;
        }

        var dialog = new ContentDialog
        {
            XamlRoot = resolved,
            Title = title,
            Content = new TextBlock
            {
                Text = message,
                TextWrapping = TextWrapping.WrapWholeWords
            },
            PrimaryButtonText = primaryText,
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Close
        };

        return await ShowSafeAsync(dialog) == ContentDialogResult.Primary;
    }

    /// <summary>Prompts the user for an interactive SSH password and/or private-key passphrase.</summary>
    public static async Task<RuntimeCredentials?> PromptRuntimeCredentialsAsync(
        XamlRoot? xamlRoot,
        HostProfile host,
        bool needsPassword,
        bool needsPassphrase)
    {
        if (!needsPassword && !needsPassphrase)
        {
            return new RuntimeCredentials();
        }

        XamlRoot? resolved = ResolveXamlRoot(xamlRoot);
        if (resolved is null)
        {
            return null;
        }

        var panel = new StackPanel { Spacing = 12, MinWidth = 340 };
        panel.Children.Add(new TextBlock
        {
            Text = $"Target: {host.EndpointDisplay}",
            Opacity = 0.8
        });

        PasswordBox? passwordBox = null;
        PasswordBox? passphraseBox = null;

        if (needsPassword)
        {
            passwordBox = new PasswordBox
            {
                Header = $"Password for {host.Username}",
                PlaceholderText = "Enter SSH password"
            };
            panel.Children.Add(passwordBox);
        }

        if (needsPassphrase)
        {
            passphraseBox = new PasswordBox
            {
                Header = "SSH Key Passphrase",
                PlaceholderText = "Enter passphrase to unlock private key"
            };
            panel.Children.Add(passphraseBox);
        }

        var dialog = new ContentDialog
        {
            XamlRoot = resolved,
            Title = needsPassword ? "SSH Authentication" : "Unlock SSH Key",
            Content = panel,
            PrimaryButtonText = "Connect",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary
        };

        ContentDialogResult res = await ShowSafeAsync(dialog);
        if (res != ContentDialogResult.Primary)
        {
            return null;
        }

        return new RuntimeCredentials(
            Password: passwordBox?.Password,
            KeyPassphrase: passphraseBox?.Password);
    }

    /// <summary>
    /// Marshals a TOFU host-key approval prompt safely from an SSH.NET background thread onto the UI thread.
    /// </summary>
    public static HostKeyApprovalCallback CreateHostKeyCallback(DispatcherQueue dispatcher, Func<XamlRoot?> getXamlRoot)
    {
        return info =>
        {
            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

            bool enqueued = dispatcher.TryEnqueue(async () =>
            {
                try
                {
                    XamlRoot? root = ResolveXamlRoot(getXamlRoot());
                    if (root is null)
                    {
                        tcs.TrySetResult(false);
                        return;
                    }

                    var panel = new StackPanel { Spacing = 10, MaxWidth = 480 };

                    if (info.IsKeyChanged)
                    {
                        var warnBorder = new Border
                        {
                            Background = new SolidColorBrush(Color.FromArgb(40, 232, 17, 35)),
                            BorderBrush = new SolidColorBrush(Color.FromArgb(200, 232, 17, 35)),
                            BorderThickness = new Thickness(1),
                            CornerRadius = new CornerRadius(6),
                            Padding = new Thickness(12)
                        };
                        warnBorder.Child = new TextBlock
                        {
                            Text = "WARNING: The remote host key has CHANGED since you last connected! This could indicate a man-in-the-middle attack or a reinstalled server.",
                            TextWrapping = TextWrapping.WrapWholeWords,
                            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold
                        };
                        panel.Children.Add(warnBorder);
                    }
                    else
                    {
                        panel.Children.Add(new TextBlock
                        {
                            Text = "The authenticity of this SSH host cannot be verified yet. Do you want to trust and save this host key?",
                            TextWrapping = TextWrapping.WrapWholeWords
                        });
                    }

                    panel.Children.Add(new TextBlock
                    {
                        Text = $"Host: {info.Hostname}:{info.Port}\nAlgorithm: {info.Algorithm}",
                        IsTextSelectionEnabled = true
                    });

                    panel.Children.Add(new TextBlock
                    {
                        Text = $"Fingerprint:\n{info.FingerprintSha256}",
                        FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                        FontSize = 12,
                        TextWrapping = TextWrapping.Wrap,
                        IsTextSelectionEnabled = true
                    });

                    if (info.IsKeyChanged && !string.IsNullOrEmpty(info.PreviousFingerprintSha256))
                    {
                        panel.Children.Add(new TextBlock
                        {
                            Text = $"Previous Fingerprint:\n{info.PreviousFingerprintSha256}",
                            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                            FontSize = 12,
                            Opacity = 0.75,
                            TextWrapping = TextWrapping.Wrap,
                            IsTextSelectionEnabled = true
                        });
                    }

                    var dialog = new ContentDialog
                    {
                        XamlRoot = root,
                        Title = info.IsKeyChanged ? "Host Key Changed!" : "Verify SSH Host Key",
                        Content = panel,
                        PrimaryButtonText = info.IsKeyChanged ? "Trust New Key Anyway" : "Trust & Connect",
                        CloseButtonText = "Abort",
                        DefaultButton = info.IsKeyChanged ? ContentDialogButton.Close : ContentDialogButton.Primary
                    };

                    ContentDialogResult result = await ShowSafeAsync(dialog);
                    tcs.TrySetResult(result == ContentDialogResult.Primary);
                }
                catch
                {
                    tcs.TrySetResult(false);
                }
            });

            if (!enqueued)
            {
                tcs.TrySetResult(false);
            }

            return tcs.Task;
        };
    }

    /// <summary>Formats a byte count into a compact human-readable size string (e.g. <c>1.45 MB</c>).</summary>
    public static string FormatFileSize(long bytes)
    {
        if (bytes < 0) return "—";
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double size = bytes;
        int idx = 0;
        while (size >= 1024 && idx < units.Length - 1)
        {
            size /= 1024;
            idx++;
        }

        return idx == 0 ? $"{size:0} {units[idx]}" : $"{size:0.##} {units[idx]}";
    }
}

