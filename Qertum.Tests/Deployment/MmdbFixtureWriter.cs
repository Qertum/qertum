using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Qertum.Tests.Deployment;

/// <summary>
/// Writes a tiny MaxMind DB (format 2.0, IPv6 tree, 32-bit records) so geolocation tests need no real database.
/// Supports the value types the city schema uses: maps, arrays, UTF-8 strings, doubles, unsigned integers, booleans.
/// </summary>
internal static class MmdbFixtureWriter
{
    public static byte[] Build(IEnumerable<(string Network, Dictionary<string, object> Record)> entries, DateTimeOffset buildDate,
        string databaseType = "DBIP-City-Lite")
    {
        const long Empty = -1;
        var nodes = new List<long[]> { new[] { Empty, Empty } };
        using var data = new MemoryStream();
        var offsets = new List<int>();
        foreach (var (text, record) in entries)
        {
            var network = IPNetwork.Parse(text);
            var dataIndex = offsets.Count;
            offsets.Add((int)data.Position);
            Encode(data, record);

            var bytes = To16(network.BaseAddress);
            var prefix = network.BaseAddress.AddressFamily == AddressFamily.InterNetwork ? network.PrefixLength + 96 : network.PrefixLength;
            var node = 0;
            for (var i = 0; i < prefix; i++)
            {
                var bit = (bytes[i / 8] >> (7 - i % 8)) & 1;
                if (i == prefix - 1)
                {
                    nodes[node][bit] = -(2 + dataIndex);
                    break;
                }
                var next = nodes[node][bit];
                if (next < Empty) throw new InvalidOperationException($"{text} lies inside an earlier, shorter network.");
                if (next == Empty)
                {
                    nodes.Add([Empty, Empty]);
                    next = nodes.Count - 1;
                    nodes[node][bit] = next;
                }
                node = (int)next;
            }
        }

        using var output = new MemoryStream();
        var count = nodes.Count;
        Span<byte> record32 = stackalloc byte[4];
        foreach (var n in nodes)
            foreach (var r in n)
            {
                var value = r >= 0 ? r : r == Empty ? count : count + 16 + offsets[(int)(-(r + 2))];
                BinaryPrimitives.WriteUInt32BigEndian(record32, (uint)value);
                output.Write(record32);
            }
        output.Write(new byte[16]);
        data.Position = 0;
        data.CopyTo(output);
        output.Write([0xAB, 0xCD, 0xEF]);
        output.Write(Encoding.ASCII.GetBytes("MaxMind.com"));
        Encode(output, new Dictionary<string, object>
        {
            ["node_count"] = (uint)count,
            ["record_size"] = (ushort)32,
            ["ip_version"] = (ushort)6,
            ["database_type"] = databaseType,
            ["languages"] = new object[] { "en" },
            ["binary_format_major_version"] = (ushort)2,
            ["binary_format_minor_version"] = (ushort)0,
            ["build_epoch"] = (ulong)buildDate.ToUnixTimeSeconds(),
            ["description"] = new Dictionary<string, object> { ["en"] = "test fixture" }
        });
        return output.ToArray();
    }

    /// <summary>A city-schema record the way DB-IP Lite writes it.</summary>
    public static Dictionary<string, object> City(string city, string countryCode, string country, double latitude, double longitude) => new()
    {
        ["city"] = new Dictionary<string, object> { ["names"] = new Dictionary<string, object> { ["en"] = city } },
        ["country"] = new Dictionary<string, object>
        {
            ["iso_code"] = countryCode, ["is_in_european_union"] = true,
            ["names"] = new Dictionary<string, object> { ["en"] = country }
        },
        ["location"] = new Dictionary<string, object> { ["latitude"] = latitude, ["longitude"] = longitude }
    };

    private static byte[] To16(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        if (bytes.Length == 16) return bytes;
        var wide = new byte[16];
        bytes.CopyTo(wide, 12);
        return wide;
    }

    private static void Encode(Stream s, object value)
    {
        switch (value)
        {
            case string text:
                var utf8 = Encoding.UTF8.GetBytes(text);
                Control(s, 2, utf8.Length);
                s.Write(utf8);
                break;
            case double d:
                Control(s, 3, 8);
                Span<byte> eight = stackalloc byte[8];
                BinaryPrimitives.WriteDoubleBigEndian(eight, d);
                s.Write(eight);
                break;
            case ushort u16: Unsigned(s, 5, u16); break;
            case uint u32: Unsigned(s, 6, u32); break;
            case ulong u64: Unsigned(s, 9, u64); break;
            case bool b: Control(s, 14, b ? 1 : 0); break;
            case Dictionary<string, object> map:
                Control(s, 7, map.Count);
                foreach (var (key, item) in map)
                {
                    Encode(s, key);
                    Encode(s, item);
                }
                break;
            case object[] array:
                Control(s, 11, array.Length);
                foreach (var item in array) Encode(s, item);
                break;
            default: throw new NotSupportedException(value.GetType().Name);
        }
    }

    private static void Unsigned(Stream s, int type, ulong value)
    {
        var bytes = new List<byte>();
        for (var v = value; v > 0; v >>= 8) bytes.Insert(0, (byte)v);
        Control(s, type, bytes.Count);
        s.Write(bytes.ToArray());
    }

    private static void Control(Stream s, int type, int size)
    {
        var first = type <= 7 ? type << 5 : 0;
        byte[] extra;
        if (size < 29) { first |= size; extra = []; }
        else if (size < 285) { first |= 29; extra = [(byte)(size - 29)]; }
        else if (size < 65821) { first |= 30; extra = [(byte)((size - 285) >> 8), (byte)(size - 285)]; }
        else { first |= 31; var v = size - 65821; extra = [(byte)(v >> 16), (byte)(v >> 8), (byte)v]; }
        s.WriteByte((byte)first);
        if (type > 7) s.WriteByte((byte)(type - 7));
        s.Write(extra);
    }
}
