namespace WallSight.Stealer.Utils
{
    public static class Base64Util
    {
        public static bool IsBase64Char(byte b)
        {
            char c = (char)b;
            return (c >= 'A' && c <= 'Z') ||
                   (c >= 'a' && c <= 'z') ||
                   (c >= '0' && c <= '9') ||
                   c == '+' || c == '/' || c == '=';
        }
    }
}
