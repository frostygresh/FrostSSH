using System.Diagnostics;
using FrostSSH.Services;
using Microsoft.UI.Xaml;

namespace FrostSSH;

/// <summary>
/// WinUI 3 application entry point responsible for initializing the vault, activating <see cref="MainWindow"/>,
/// and capturing unhandled exceptions to <c>%LocalAppData%\FrostSSH\crash.log</c>.
/// </summary>
public partial class App : Application
{
    private Window? _window;

    public App()
    {
        InitializeComponent();
        UnhandledException += App_UnhandledException;
        AppDomain.CurrentDomain.UnhandledException += CurrentDomain_UnhandledException;
        TaskScheduler.UnobservedTaskException += TaskScheduler_UnobservedTaskException;
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        try
        {
            // Ensure vault is initialized synchronously on startup before activating the window
            _ = AppServices.Instance.Vault.GetSettings();

            _window = new MainWindow();
            _window.Activate();
        }
        catch (Exception ex)
        {
            WriteCrashLog("OnLaunched", ex);
            throw;
        }
    }

    private void App_UnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
    {
        WriteCrashLog("Xaml.UnhandledException", e.Exception);
    }

    private static void CurrentDomain_UnhandledException(object sender, System.UnhandledExceptionEventArgs e)
    {
        if (e.ExceptionObject is Exception ex)
        {
            WriteCrashLog("AppDomain.UnhandledException", ex);
        }
    }

    private static void TaskScheduler_UnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        WriteCrashLog("TaskScheduler.UnobservedTaskException", e.Exception);
    }

    /// <summary>
    /// Appends diagnostic details for an unhandled exception to <c>%LocalAppData%\FrostSSH\crash.log</c>.
    /// </summary>
    public static void WriteCrashLog(string source, Exception? ex)
    {
        try
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "FrostSSH");
            Directory.CreateDirectory(dir);
            string logPath = Path.Combine(dir, "crash.log");
            string entry = $"[{DateTimeOffset.Now:O}] [{source}]\n{ex}\n\n";
            File.AppendAllText(logPath, entry);
            Debug.WriteLine(entry);
        }
        catch
        {
            // Ignore logging errors
        }
    }
}
