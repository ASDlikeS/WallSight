using System.Runtime.InteropServices;

namespace WallSight.Stealer.WinAPI;

[StructLayout(LayoutKind.Sequential)]
internal struct SYSTEM_HANDLE_ENTRY
{
    public IntPtr Object;
    public IntPtr UniqueProcessId;
    public IntPtr HandleValue;
    public uint GrantedAccess;
    public ushort CreatorBackTraceIndex;
    public ushort ObjectTypeIndex;
    public uint HandleAttributes;
    public uint Reserved;
}
