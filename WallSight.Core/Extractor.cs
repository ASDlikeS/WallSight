using System.Reflection;

namespace WallSight.Core;

public static class Extractor
{
    public static byte[] ExtractResource(string name, string projectName)
    {
        var asm = Assembly.GetExecutingAssembly();
        string resourceName = $"WallSight.{projectName}.Resources.{name}";
        using var stream =
            asm.GetManifestResourceStream(resourceName)
            ?? throw new FileNotFoundException($"Resource {name} doesn't exist");
        byte[] bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        return bytes;
    }
}
