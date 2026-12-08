// Conformance driver for .NET (System.Security.Cryptography.MLKem / MLDsa).
// Reads JSON Lines test cases on stdin, writes exactly one JSON line per case on stdout.
// It never compares against expected values; the harness does that.
// On Linux, .NET's MLKem/MLDsa are thin wrappers over the system OpenSSL (libcrypto >= 3.5).
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

static class Driver
{
    const string NoEncapRand = "MLKem.Encapsulate has no parameter for the encapsulation randomness m (always draws it internally)";
    const string NoSignRand = "MLDsa.SignData/SignPreHash/SignMu expose no deterministic mode and no way to supply rnd (hedged signing with internal randomness only)";
    const string NoInternalMsg = "no ML-DSA.Sign_internal/Verify_internal on a raw M' (only SignMu/VerifyMu on an external mu)";

    static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    static byte[] HexField(JsonElement c, string k)
    {
        if (!c.TryGetProperty(k, out var v) || v.ValueKind != JsonValueKind.String)
            throw new ArgumentException($"missing field \"{k}\"");
        return Convert.FromHexString(v.GetString());
    }

    static string Str(JsonElement c, string k) =>
        c.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : "";

    static string Emit(object id, string status, params (string, object)[] fields)
    {
        var d = new Dictionary<string, object> { ["id"] = id, ["status"] = status };
        foreach (var (k, v) in fields) d[k] = v;
        return JsonSerializer.Serialize(d);
    }

    static MLKemAlgorithm KemAlg(string p) => p switch
    {
        "ML-KEM-512" => MLKemAlgorithm.MLKem512,
        "ML-KEM-768" => MLKemAlgorithm.MLKem768,
        "ML-KEM-1024" => MLKemAlgorithm.MLKem1024,
        _ => null,
    };

    static MLDsaAlgorithm DsaAlg(string p) => p switch
    {
        "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
        "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
        "ML-DSA-87" => MLDsaAlgorithm.MLDsa87,
        _ => null,
    };

    // HashML-DSA: (OID, hash function) for the pre-hash. null hash function => no .NET API for it.
    static (string oid, Func<byte[], byte[]> h) PreHash(string alg) => alg switch
    {
        "SHA2-224" => ("2.16.840.1.101.3.4.2.4", null),
        "SHA2-256" => ("2.16.840.1.101.3.4.2.1", SHA256.HashData),
        "SHA2-384" => ("2.16.840.1.101.3.4.2.2", SHA384.HashData),
        "SHA2-512" => ("2.16.840.1.101.3.4.2.3", SHA512.HashData),
        "SHA2-512/224" => ("2.16.840.1.101.3.4.2.5", null),
        "SHA2-512/256" => ("2.16.840.1.101.3.4.2.6", null),
        "SHA3-224" => ("2.16.840.1.101.3.4.2.7", null),
        "SHA3-256" => ("2.16.840.1.101.3.4.2.8", SHA3_256.IsSupported ? SHA3_256.HashData : null),
        "SHA3-384" => ("2.16.840.1.101.3.4.2.9", SHA3_384.IsSupported ? SHA3_384.HashData : null),
        "SHA3-512" => ("2.16.840.1.101.3.4.2.10", SHA3_512.IsSupported ? SHA3_512.HashData : null),
        "SHAKE-128" => ("2.16.840.1.101.3.4.2.11", Shake128.IsSupported ? (m => Shake128.HashData(m, 32)) : null),
        "SHAKE-256" => ("2.16.840.1.101.3.4.2.12", Shake256.IsSupported ? (m => Shake256.HashData(m, 64)) : null),
        _ => (null, null),
    };

    static string Handle(JsonElement c)
    {
        object id = c.TryGetProperty("id", out var idv) ? (idv.ValueKind == JsonValueKind.String ? idv.GetString() : idv.ToString()) : null;
        try
        {
            string op = Str(c, "op"), param = Str(c, "param");
            if (op == "lms.verify")
                return Emit(id, "unsupported", ("detail", ".NET has no LMS/HSS API"));
            if (op.StartsWith("mlkem."))
            {
                if (!MLKem.IsSupported) return Emit(id, "unsupported", ("detail", "MLKem.IsSupported == false on this platform/OpenSSL"));
                var alg = KemAlg(param);
                if (alg == null) return Emit(id, "unsupported", ("detail", "unknown param " + param));
                switch (op)
                {
                    case "mlkem.keygen":
                    {
                        var seed = HexField(c, "d").Concat(HexField(c, "z")).ToArray();
                        using var k = MLKem.ImportPrivateSeed(alg, seed);
                        return Emit(id, "ok", ("ek", Hex(k.ExportEncapsulationKey())), ("dk", Hex(k.ExportDecapsulationKey())));
                    }
                    case "mlkem.encap":
                        return Emit(id, "unsupported", ("detail", NoEncapRand));
                    case "mlkem.decap":
                    {
                        using var k = MLKem.ImportDecapsulationKey(alg, HexField(c, "dk"));
                        return Emit(id, "ok", ("k", Hex(k.Decapsulate(HexField(c, "c")))));
                    }
                    case "mlkem.ekcheck":
                    {
                        // accepted = ImportEncapsulationKey succeeds AND the key can be used for Encapsulate.
                        bool acc;
                        try
                        {
                            using var k = MLKem.ImportEncapsulationKey(alg, HexField(c, "ek"));
                            k.Encapsulate(out _, out _);
                            acc = true;
                        }
                        catch (CryptographicException) { acc = false; }
                        return Emit(id, "ok", ("accepted", acc));
                    }
                    case "mlkem.dkcheck":
                    {
                        // accepted = ImportDecapsulationKey succeeds AND the key can be used for Decapsulate
                        // (on an all-zero ciphertext of the right length).
                        bool acc;
                        try
                        {
                            using var k = MLKem.ImportDecapsulationKey(alg, HexField(c, "dk"));
                            k.Decapsulate(new byte[alg.CiphertextSizeInBytes]);
                            acc = true;
                        }
                        catch (CryptographicException) { acc = false; }
                        return Emit(id, "ok", ("accepted", acc));
                    }
                }
                return Emit(id, "unsupported", ("detail", "unknown op " + op));
            }
            if (op.StartsWith("mldsa."))
            {
                if (!MLDsa.IsSupported) return Emit(id, "unsupported", ("detail", "MLDsa.IsSupported == false on this platform/OpenSSL"));
                var alg = DsaAlg(param);
                if (alg == null) return Emit(id, "unsupported", ("detail", "unknown param " + param));
                string iface = Str(c, "interface"), pre = Str(c, "prehash");
                bool hasMu = c.TryGetProperty("mu", out _);
                switch (op)
                {
                    case "mldsa.keygen":
                    {
                        using var k = MLDsa.ImportMLDsaPrivateSeed(alg, HexField(c, "seed"));
                        return Emit(id, "ok", ("pk", Hex(k.ExportMLDsaPublicKey())), ("sk", Hex(k.ExportMLDsaPrivateKey())));
                    }
                    case "mldsa.sign":
                        if (iface == "internal" && !hasMu) return Emit(id, "unsupported", ("detail", NoInternalMsg));
                        return Emit(id, "unsupported", ("detail", NoSignRand));
                    case "mldsa.verify":
                    {
                        var sig = HexField(c, "signature");
                        if (iface == "internal")
                        {
                            if (!hasMu) return Emit(id, "unsupported", ("detail", NoInternalMsg));
                            using var k = MLDsa.ImportMLDsaPublicKey(alg, HexField(c, "pk"));
                            return Emit(id, "ok", ("accepted", k.VerifyMu(HexField(c, "mu"), sig)));
                        }
                        if (iface != "external") return Emit(id, "unsupported", ("detail", "unknown interface " + iface));
                        var ctx = c.TryGetProperty("context", out _) ? HexField(c, "context") : Array.Empty<byte>();
                        var msg = HexField(c, "message");
                        if (pre == "pure")
                        {
                            using var k = MLDsa.ImportMLDsaPublicKey(alg, HexField(c, "pk"));
                            return Emit(id, "ok", ("accepted", k.VerifyData(msg, sig, ctx)));
                        }
                        if (pre == "preHash")
                        {
                            string ha = Str(c, "hashAlg");
                            var (oid, h) = PreHash(ha);
                            if (oid == null) return Emit(id, "unsupported", ("detail", "unknown hashAlg " + ha));
                            if (h == null) return Emit(id, "unsupported", ("detail", $"no .NET hash API for {ha} (VerifyPreHash takes a caller-computed hash)"));
                            using var k = MLDsa.ImportMLDsaPublicKey(alg, HexField(c, "pk"));
                            return Emit(id, "ok", ("accepted", k.VerifyPreHash(h(msg), sig, oid, ctx)));
                        }
                        return Emit(id, "unsupported", ("detail", "unknown prehash mode " + pre));
                    }
                }
                return Emit(id, "unsupported", ("detail", "unknown op " + op));
            }
            return Emit(id, "unsupported", ("detail", "unknown op " + op));
        }
        catch (Exception e)
        {
            return Emit(id, "error", ("detail", e.GetType().Name + ": " + e.Message));
        }
    }

    static string NativeProvider()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Linux) && !RuntimeInformation.IsOSPlatform(OSPlatform.FreeBSD))
            return "platform crypto (" + RuntimeInformation.OSDescription + ")";
        try
        {
            long v = SafeEvpPKeyHandle.OpenSslVersion; // OPENSSL_VERSION_NUMBER: 0xMNN00PP0L
            long major = (v >> 28) & 0xF, minor = (v >> 20) & 0xFF, patch = (v >> 4) & 0xFF;
            return $"system OpenSSL {major}.{minor}.{patch} (0x{v:x})";
        }
        catch (Exception e) { return "system OpenSSL (version unavailable: " + e.Message + ")"; }
    }

    static int Main()
    {
        var stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = false };
        var meta = new Dictionary<string, object>
        {
            ["id"] = "__meta__",
            ["library"] = "dotnet",
            ["version"] = RuntimeInformation.FrameworkDescription + "; " + NativeProvider(),
            ["detail"] = "System.Security.Cryptography.MLKem/MLDsa; on Linux these delegate to the system libcrypto",
        };
        stdout.WriteLine(JsonSerializer.Serialize(meta));
        stdout.Flush();
        var stdin = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8);
        string line;
        while ((line = stdin.ReadLine()) != null)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            string res;
            try
            {
                using var doc = JsonDocument.Parse(line);
                res = Handle(doc.RootElement);
            }
            catch (Exception e)
            {
                res = Emit(null, "error", ("detail", "bad input line: " + e.Message));
            }
            stdout.WriteLine(res);
        }
        stdout.Flush();
        return 0;
    }
}
