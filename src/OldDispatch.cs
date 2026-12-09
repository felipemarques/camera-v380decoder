using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace V380Decoder.src
{
    /// <summary>
    /// "Old platform" TCP dispatch (DispatchServerGetter, TCP :8000) - the relay
    /// list the Android app actually uses for media. Unlike the HTTP
    /// get_stream_server list (client-geo), this query carries the encrypted
    /// deviceId, so the returned relays are the camera's HOME relays.
    ///
    /// Request (144 bytes): [0]=cmd 100 LE16, [2]=enc1Len LE16, enc1,
    ///   enc2Len LE16, enc2, randomKey16 (plain), zeros.
    ///   enc1 = AES-128-ECB-PKCS5( AES-128-ECB-PKCS5(devIdString, "macrovideo+*#!^@"), randomKey )
    ///   enc2 = AES-128-ECB-PKCS5( AES-128-ECB-PKCS5(portU32LE ‖ randomKey,  "macrovideo+*#!^@"), randomKey )
    /// Response (64 bytes): [0]=result LE16 (200 ok, 250 none), [6]=numNormal,
    ///   [7]=numPano, [8..] = u32 LE relay IPs (low byte = first octet).
    /// </summary>
    public static class OldDispatch
    {
        static readonly string[] HostsCn = { "120.26.209.166", "121.42.39.129", "118.190.44.8" };
        static readonly string[] HostsIntl = { "47.90.0.159", "47.52.0.59", "47.88.188.193" };
        static readonly byte[] StaticKey = Encoding.ASCII.GetBytes("macrovideo+*#!^@");
        const int ReqLen = 144;

        static readonly char[] Alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".ToCharArray();

        static byte[] MakeRandomKey()
        {
            var b = new byte[16];
            RandomNumberGenerator.Fill(b);
            for (int i = 0; i < 16; i++) b[i] = (byte)Alphabet[b[i] % Alphabet.Length];
            return b;
        }

        static byte[] AesEcbPkcs5(byte[] data, byte[] key16)
        {
            using var aes = Aes.Create();
            aes.Key = key16; aes.Mode = CipherMode.ECB; aes.Padding = PaddingMode.PKCS7;
            using var enc = aes.CreateEncryptor();
            return enc.TransformFinalBlock(data, 0, data.Length);
        }

        static byte[] DoubleEncrypt(byte[] data, byte[] randomKey)
            => AesEcbPkcs5(AesEcbPkcs5(data, StaticKey), randomKey);

        public static List<string> GetRelays(uint deviceId, int port = 8800, int timeoutMs = 4000)
        {
            var result = new List<string>();
            var hosts = new List<string>();
            // Intl hosts first (our vantage is outside CN); dispa1 name as extra.
            hosts.AddRange(HostsIntl);
            hosts.AddRange(HostsCn);
            hosts.Add("dispa1.av380.net");

            foreach (var host in hosts)
            {
                try
                {
                    using var client = new TcpClient { NoDelay = true };
                    var ar = client.BeginConnect(host, 8000, null, null);
                    if (!ar.AsyncWaitHandle.WaitOne(timeoutMs)) { try { client.Close(); } catch { } continue; }
                    client.EndConnect(ar);
                    using var stream = client.GetStream();

                    var randomKey = MakeRandomKey();
                    var devBytes = Encoding.UTF8.GetBytes(deviceId.ToString());
                    var enc1 = DoubleEncrypt(devBytes, randomKey);

                    var header20 = new byte[20];
                    header20[0] = (byte)port; header20[1] = (byte)(port >> 8);
                    header20[2] = (byte)(port >> 16); header20[3] = (byte)(port >> 24);
                    Array.Copy(randomKey, 0, header20, 4, 16);
                    var enc2 = DoubleEncrypt(header20, randomKey);

                    var req = new byte[ReqLen];
                    req[0] = 100; req[1] = 0;                       // cmd 100 LE16
                    req[2] = (byte)enc1.Length; req[3] = 0;
                    Array.Copy(enc1, 0, req, 4, enc1.Length);
                    int o = 4 + enc1.Length;
                    req[o] = (byte)enc2.Length; req[o + 1] = 0;
                    Array.Copy(enc2, 0, req, o + 2, enc2.Length);
                    o = o + 2 + enc2.Length;
                    Array.Copy(randomKey, 0, req, o, 16);

                    stream.Write(req, 0, ReqLen);
                    stream.Flush();

                    // wait for >=64 bytes (app polls available() with 50ms sleeps)
                    var resp = new byte[64];
                    int got = 0;
                    var deadline = DateTime.Now.AddMilliseconds(timeoutMs);
                    while (DateTime.Now < deadline && got < 64)
                    {
                        if (!stream.DataAvailable) { Thread.Sleep(30); continue; }
                        int n = stream.Read(resp, got, 64 - got);
                        if (n <= 0) break;
                        got += n;
                    }
                    try { client.Close(); } catch { }
                    if (got < 64) continue;

                    int res = resp[0] | (resp[1] << 8);
                    if (res != 200 && res != 250) continue;
                    int numNormal = resp[6], numPano = resp[7];
                    int total = numNormal + numPano;
                    if (total <= 0 || total > 14) continue;

                    for (int i = 0; i < total; i++)
                    {
                        uint v = (uint)(resp[8 + i * 4] | (resp[9 + i * 4] << 8) | (resp[10 + i * 4] << 16) | (resp[11 + i * 4] << 24));
                        string ip = $"{v & 0xff}.{(v >> 8) & 0xff}.{(v >> 16) & 0xff}.{(v >> 24) & 0xff}";
                        if (!result.Contains(ip)) result.Add(ip);
                    }
                    Console.Error.WriteLine($"[OLD-DISPATCH] {host}: result={res} normal={numNormal} pano={numPano} relays=[{string.Join(", ", result)}]");
                    if (result.Count > 0) return result;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"[OLD-DISPATCH] {host} failed: {ex.Message}");
                }
            }
            return result;
        }
    }
}
