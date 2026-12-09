using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace V380Decoder.src
{
    /// <summary>
    /// V380 "MQ"/IOT crypto + TR framing, reverse-engineered from the Android app
    /// (libhsMediaLibrary.so / libed25519.so / libaes.so + jadx sources, 2026-10-15).
    ///
    /// Key exchange (in-band on the media/363 connection):
    ///   seed = 32 random ASCII alphanumerics (this IS the X25519 private key)
    ///   pub  = X25519(seed, 9)
    ///   cS   = base64(sha256(pub))
    ///   req  : TR frame, method_id 196872 (TSK_EXCHANGE),
    ///          params = {"uuid": "<guid>", "cS": cS}
    ///   resp : {"result":{"code":1000},"data":{"pubkC":b64,"sid":n,"exp":n}}
    ///   sKey = X25519(seed, b64decode(pubkC))    // 32 bytes
    ///   AES-128 key = sKey[0:16], IV = sKey[16:32]   (CBC, zeros padding)
    ///
    /// TR frame (createCommonJsonRequestBuffer, isMR=true over the relay):
    ///   [0..4)   = 1200 u32le          (only when isMR; total 64B, rest zero)
    ///   [4..8)   = 16+jsonLen u32le
    ///   [64..68) = 0x38030818 u32le    (CMD_COMMON_IOT)
    ///   [68]     = version = 1
    ///   [69]     = secureType (0 = plaintext JSON)
    ///   [70]     = sessionId
    ///   [71]     = magicNum
    ///   [72..76) = 0
    ///   [76..80) = jsonLen u32le
    ///   json     = {"id":rand,"method_id":n,"chn":1,"ts":epoch,"params":{...}}
    /// </summary>
    public static class IotCrypto
    {
        public const uint CmdCommonIot = 0x38030818;   // 939722776
        public const int MethodTaskExchange = 196872;  // MVS_IOTC_MTHID_Q_TSK_EXCHANGE
        public const int MethodLiveCtrlRequest = 197122; // METHOD_ID_LIVE_CTRL_REQUEST (0x30202)

        static readonly System.Numerics.BigInteger P = (System.Numerics.BigInteger.One << 255) - 19;
        static readonly System.Numerics.BigInteger A24 = 121665;

        // ------------------------------------------------------------- X25519

        static System.Numerics.BigInteger DecodeLE(byte[] b, int off, int len, bool maskHigh)
        {
            var tmp = new byte[len];
            Array.Copy(b, off, tmp, 0, len);
            if (maskHigh) tmp[len - 1] &= 0x7f;
            return FromLE(tmp);
        }

        static System.Numerics.BigInteger FromLE(byte[] b)
        {
            var v = new System.Numerics.BigInteger(0);
            for (int i = b.Length - 1; i >= 0; i--)
                v = (v << 8) | b[i];
            return v;
        }

        static byte[] ToLE32(System.Numerics.BigInteger v)
        {
            var outp = new byte[32];
            var tmp = v;   // v is already reduced mod P; do NOT bitwise-mask with P (P has zero bits!)
            for (int i = 0; i < 32; i++) { outp[i] = (byte)(tmp & 0xff); tmp >>= 8; }
            return outp;
        }

        static void CondSwapRef(ref System.Numerics.BigInteger a, ref System.Numerics.BigInteger b, int swap)
        {
            if (swap != 0) { var t = a; a = b; b = t; }
        }

        /// <summary>RFC 7748 X25519 (Montgomery ladder, BigInteger — perf is irrelevant here).</summary>
        public static byte[] X25519(byte[] scalar32, byte[] uCoord32)
        {
            var k = (byte[])scalar32.Clone();
            k[0] &= 248; k[31] &= 127; k[31] |= 64;
            var u = DecodeLE(uCoord32, 0, 32, true) % P;

            var x2 = System.Numerics.BigInteger.One; var z2 = System.Numerics.BigInteger.Zero;
            var x3 = u; var z3 = System.Numerics.BigInteger.One;
            var swap = 0;
            for (int t = 254; t >= 0; t--)
            {
                int kt = (k[t >> 3] >> (t & 7)) & 1;
                swap ^= kt;
                CondSwapRef(ref x2, ref x3, swap);
                CondSwapRef(ref z2, ref z3, swap);
                swap = kt;

                var a = (x2 + z2) % P;
                var aa = a * a % P;
                var b = (x2 - z2 + P) % P;
                var bb = b * b % P;
                var e = (aa - bb + P) % P;
                var c = (x3 + z3) % P;
                var d = (x3 - z3 + P) % P;
                var da = d * a % P;
                var cb = c * b % P;
                x3 = (da + cb) % P; x3 = x3 * x3 % P;
                z3 = (da - cb + P) % P; z3 = z3 * z3 % P; z3 = u * z3 % P;
                x2 = aa * bb % P;
                z2 = e * ((aa + A24 * e) % P) % P;
            }
            CondSwapRef(ref x2, ref x3, swap);
            CondSwapRef(ref z2, ref z3, swap);
            var res = x2 * System.Numerics.BigInteger.ModPow(z2, P - 2, P) % P;
            return ToLE32(res);
        }

        public static byte[] BasePoint() { var b = new byte[32]; b[0] = 9; return b; }

        /// <summary>Verifies the implementation against RFC 7748 §5.2 vector 1; returns false on mismatch.</summary>
        public static bool SelfTest()
        {
            byte[] Hex(string s) { var b = new byte[s.Length / 2]; for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(2 * i, 2), 16); return b; }
            var priv = Hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
            var pubIn = Hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
            var expect = Hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
            var got = X25519(priv, pubIn);
            return got.SequenceEqual(expect);
        }

        // ------------------------------------------------------- app-side keys

        static readonly char[] SeedAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".ToCharArray();

        /// <summary>App behavior (ED25519Utils.createSeedByte → getCharAndNumr(32)): 32 ASCII alphanumerics.</summary>
        public static byte[] MakeSeed()
        {
            var b = new byte[32];
            RandomNumberGenerator.Fill(b);
            for (int i = 0; i < 32; i++) b[i] = (byte)SeedAlphabet[b[i] % SeedAlphabet.Length];
            return b;
        }

        public static byte[] Sha256(byte[] data) => SHA256.HashData(data);

        public static byte[] PubFromSeed(byte[] seed) => X25519(seed, BasePoint());

        public static byte[] SharedFromSeedAndPub(byte[] seed, byte[] peerPub) => X25519(seed, peerPub);

        // ---------------------------------------------------------- TR framing

        public static byte[] BuildTrRequest(bool isMr, int methodId, int chn, byte secureType,
                                            byte sessionId, byte magicNum, int randId, string json)
            => BuildTrRequestRaw(isMr, methodId, chn, secureType, sessionId, magicNum, randId, Encoding.UTF8.GetBytes(json));

        public static byte[] BuildTrRequestRaw(bool isMr, int methodId, int chn, byte secureType,
                                               byte sessionId, byte magicNum, int randId, byte[] jsonBytes)
        {
            int trOff = isMr ? 64 : 0;
            var buf = new byte[trOff + 16 + jsonBytes.Length];
            if (isMr)
            {
                WriteU32(buf, 0, 1200);
                WriteU32(buf, 4, (uint)(16 + jsonBytes.Length));
            }
            WriteU32(buf, trOff + 0, CmdCommonIot);
            buf[trOff + 4] = 1;               // version
            buf[trOff + 5] = secureType;
            buf[trOff + 6] = sessionId;
            buf[trOff + 7] = magicNum;
            WriteU32(buf, trOff + 12, (uint)jsonBytes.Length);
            Array.Copy(jsonBytes, 0, buf, trOff + 16, jsonBytes.Length);
            return buf;
        }

        /// <summary>{"id":randId,"method_id":m,"chn":chn,"ts":epoch,"params":paramsJson}</summary>
        public static string BuildJson(int methodId, int chn, int randId, string paramsJson)
        {
            var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            return $"{{\"id\":{randId},\"method_id\":{methodId},\"chn\":{chn},\"ts\":{ts},\"params\":{paramsJson}}}";
        }

        public static string ExchangeParams(string uuid, byte[] pub)
        {
            var cs = Convert.ToBase64String(Sha256(pub));
            return $"{{\"uuid\":\"{uuid}\",\"cS\":\"{cs}\"}}";
        }

        public static string LiveStartParams(int quality, int audio, int vsspec)
        {
            // {"up":{"quality":0|1,"video":1,"audio":0|1,"IDRreq":1[,"vsspec":n]}}
            var vs = vsspec >= 0 ? $",\"vsspec\":{vsspec}" : "";
            return $"{{\"up\":{{\"quality\":{quality},\"video\":1,\"audio\":{audio},\"IDRreq\":1{vs}}}}}";
        }

        static void WriteU32(byte[] b, int o, uint v) { b[o] = (byte)v; b[o + 1] = (byte)(v >> 8); b[o + 2] = (byte)(v >> 16); b[o + 3] = (byte)(v >> 24); }

        // --------------------------------------------------------- resp parsing

        public sealed class TrResponse
        {
            public bool IsMr;             // had the 64-byte relay prefix
            public uint Cmd;
            public byte Version, SecureType;
            public byte[] JsonBytes = Array.Empty<byte>();
            public JsonDocument Json;
        }

        /// <summary>
        /// Reads one TR response off the stream. Tolerates both layouts:
        /// [64B MR prefix][16B TR hdr][json] and [16B TR hdr][json].
        /// Any leading bytes that are neither 1200 nor CMD_COMMON_IOT are
        /// reported via strayBytes (e.g. interleaved cmd111 keepalives).
        /// </summary>
        public static TrResponse ParseTrResponse(byte[] leading, Func<int, byte[]> readMore)
        {
            // build a working buffer: leading + whatever readMore provides
            var ms = new MemoryStream();
            ms.Write(leading, 0, leading.Length);
            int Want(int n)
            {
                while (ms.Length < n)
                {
                    var chunk = readMore((int)(n - ms.Length));
                    if (chunk == null || chunk.Length == 0) return -1;
                    ms.Write(chunk, 0, chunk.Length);
                }
                return 0;
            }
            if (Want(4) != 0) return null;
            var arr = ms.ToArray();
            uint first = arr[0] | (uint)(arr[1] << 8) | (uint)(arr[2] << 16) | (uint)(arr[3] << 24);
            int trOff = 0;
            if (first == 1200)
            {
                if (Want(64) != 0) return null;
                arr = ms.ToArray();
                trOff = 64;
            }
            if (Want(trOff + 16) != 0) return null;
            arr = ms.ToArray();
            uint cmd = (uint)(arr[trOff] | (arr[trOff + 1] << 8) | (arr[trOff + 2] << 16) | (arr[trOff + 3] << 24));
            if (cmd != CmdCommonIot) return null;
            var r = new TrResponse { IsMr = trOff == 64, Cmd = cmd, Version = arr[trOff + 4], SecureType = arr[trOff + 5] };
            int jsonLen = (int)((uint)(arr[trOff + 12] | (arr[trOff + 13] << 8) | (arr[trOff + 14] << 16) | (arr[trOff + 15] << 24)));
            if (jsonLen < 0 || jsonLen > 1 << 20) return null;
            if (Want(trOff + 16 + jsonLen) != 0) return null;
            arr = ms.ToArray();
            r.JsonBytes = arr.Skip(trOff + 16).Take(jsonLen).ToArray();
            r.Json = JsonDocument.Parse(r.JsonBytes);
            return r;
        }

        // -------------------------------------------------------------- crypto

        public static byte[] Aes128CbcDecrypt(byte[] key16, byte[] iv16, byte[] data)
        {
            using var aes = Aes.Create();
            aes.Key = key16; aes.IV = iv16; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.None;
            using var dec = aes.CreateDecryptor();
            return dec.TransformFinalBlock(data, 0, data.Length);
        }

        public static byte[] Aes128EcbDecrypt(byte[] key16, byte[] data)
        {
            using var aes = Aes.Create();
            aes.Key = key16; aes.Mode = CipherMode.ECB; aes.Padding = PaddingMode.None;
            using var dec = aes.CreateDecryptor();
            return dec.TransformFinalBlock(data, 0, data.Length);
        }

        public static byte[] Aes128CbcEncryptZeros(byte[] key16, byte[] iv16, byte[] data)
        {
            int pad = (16 - data.Length % 16) % 16;
            if (pad != 0)
            {
                var padded = new byte[data.Length + pad];
                Array.Copy(data, padded, data.Length);
                data = padded;
            }
            using var aes = Aes.Create();
            aes.Key = key16; aes.IV = iv16; aes.Mode = CipherMode.CBC; aes.Padding = PaddingMode.None;
            using var enc = aes.CreateEncryptor();
            return enc.TransformFinalBlock(data, 0, data.Length);
        }

        public static string Hex(byte[] b, int max = int.MaxValue)
        {
            var sb = new StringBuilder();
            for (int i = 0; i < b.Length && i < max; i++) sb.Append(b[i].ToString("x2"));
            return sb.ToString();
        }
    }
}
