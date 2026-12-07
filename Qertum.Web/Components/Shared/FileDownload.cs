using Microsoft.JSInterop;

namespace Qertum.Web.Components.Shared;

/// <summary>
/// Hands bytes to the browser as a file through the <c>downloadFile</c> script function.
/// </summary>
public static class FileDownload
{
    /// <summary>Text a page shows when <see cref="DownloadFileAsync"/> returns <c>false</c>.</summary>
    public const string Refused = "The browser did not save the file. Try again.";

    /// <summary>
    /// Starts the download. Returns <c>false</c> when the browser did not take the file: the script call
    /// failed, or the circuit is already gone (then nobody is left to read an error either). A script
    /// failure is an answer for the page to show, not a reason to tear the circuit down.
    /// </summary>
    public static async Task<bool> DownloadFileAsync(this IJSRuntime js, string filename, string contentType, byte[] bytes)
    {
        try
        {
            await js.InvokeVoidAsync("downloadFile", filename, contentType, Convert.ToBase64String(bytes));
            return true;
        }
        catch (JSException)
        {
            return false;
        }
        catch (JSDisconnectedException)
        {
            return false;
        }
    }
}
