using System.Reflection;

namespace WallSight.Core;

public static class Extractor
{
    public static byte[] ExtractResource(Assembly asm, string resourceName)
    {
        using var stream =
            asm.GetManifestResourceStream(resourceName)
            ?? throw new FileNotFoundException(
                $"Resource '{resourceName}' doesn't exist in {asm.GetName().Name}"
            );
        byte[] bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        return bytes;
    }
}
