using FrostSSH.Services;
using Microsoft.UI.Xaml.Controls;

namespace FrostSSH.Pages;

/// <summary>
/// Displays FrostSSH capability overview and active DPAPI vault storage location.
/// </summary>
public sealed partial class AboutPage : Page
{
    public AboutPage()
    {
        InitializeComponent();
        VaultPathInfo.Text = $"Vault location: {AppServices.Instance.Vault.VaultFilePath}";
    }
}
