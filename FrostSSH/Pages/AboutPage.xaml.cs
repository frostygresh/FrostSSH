using FrostSSH.Services;
using Microsoft.UI.Xaml.Controls;

namespace FrostSSH.Pages;

public sealed partial class AboutPage : Page
{
    public AboutPage()
    {
        InitializeComponent();
        VaultPathInfo.Text = $"Vault location: {AppServices.Instance.Vault.VaultFilePath}";
    }
}
