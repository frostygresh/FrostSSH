using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using FrostSSH.Core.Models;
using FrostSSH.Core.Security;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Renci.SshNet;

namespace FrostSSH.Core.Services;

/// <summary>
/// Result of generating a new OpenSSH key pair.
/// </summary>
public sealed record GeneratedSshKeyPair(
    string AlgorithmDisplay,
    string PublicKeyOpenSsh,
    string PrivateKeyOpenSsh,
    string FingerprintSha256,
    string Comment,
    bool HasPassphrase);

/// <summary>
/// Metadata extracted by validating an imported OpenSSH/PEM private key.
/// </summary>
public sealed record ImportedSshKeyInfo(
    string AlgorithmDisplay,
    string PublicKeyOpenSsh,
    string FingerprintSha256,
    bool HasPassphrase);

/// <summary>
/// Generates standards-compliant OpenSSH v1 key pairs (Ed25519, RSA, ECDSA) with optional
/// bcrypt + AES-256-CTR passphrase encryption, and validates/imports existing SSH private keys.
/// </summary>
public sealed class SshKeyGeneratorService
{
    // Null-terminated magic header defined by the OpenSSH private key v1 specification (PROTOCOL.key).
    private static readonly byte[] OpenSshMagic = "openssh-key-v1\0"u8.ToArray();

    /// <summary>
    /// Generates a new OpenSSH key pair using <paramref name="algorithm"/>, optionally encrypted with <paramref name="passphrase"/>.
    /// </summary>
    public GeneratedSshKeyPair Generate(SshKeyAlgorithm algorithm, string comment = "", string? passphrase = null)
    {
        comment = comment?.Trim() ?? string.Empty;
        string? cleanPassphrase = string.IsNullOrEmpty(passphrase) ? null : passphrase;

        return algorithm switch
        {
            SshKeyAlgorithm.Ed25519 => GenerateEd25519(comment, cleanPassphrase),
            SshKeyAlgorithm.Rsa2048 => GenerateRsa(2048, "RSA 2048", comment, cleanPassphrase),
            SshKeyAlgorithm.Rsa3072 => GenerateRsa(3072, "RSA 3072", comment, cleanPassphrase),
            SshKeyAlgorithm.Rsa4096 => GenerateRsa(4096, "RSA 4096", comment, cleanPassphrase),
            SshKeyAlgorithm.EcdsaP256 => GenerateEcdsa(ECCurve.NamedCurves.nistP256, "nistp256", 32, "ECDSA P-256", comment, cleanPassphrase),
            SshKeyAlgorithm.EcdsaP384 => GenerateEcdsa(ECCurve.NamedCurves.nistP384, "nistp384", 48, "ECDSA P-384", comment, cleanPassphrase),
            SshKeyAlgorithm.EcdsaP521 => GenerateEcdsa(ECCurve.NamedCurves.nistP521, "nistp521", 66, "ECDSA P-521", comment, cleanPassphrase),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
        };
    }

    /// <summary>
    /// Parses an existing OpenSSH or PEM private key via SSH.NET to validate it and derive its public key and SHA-256 fingerprint.
    /// </summary>
    public ImportedSshKeyInfo InspectAndValidatePrivateKey(string privateKeyText, string? passphrase = null)
    {
        if (string.IsNullOrWhiteSpace(privateKeyText))
        {
            throw new ArgumentException("Private key text cannot be empty.", nameof(privateKeyText));
        }

        byte[] keyBytes = Encoding.UTF8.GetBytes(privateKeyText);
        using var ms = new MemoryStream(keyBytes);
        using PrivateKeyFile keyFile = string.IsNullOrEmpty(passphrase)
            ? new PrivateKeyFile(ms)
            : new PrivateKeyFile(ms, passphrase);

        var hostAlgo = keyFile.HostKeyAlgorithms.FirstOrDefault()
            ?? throw new InvalidOperationException("No supported host key algorithm found in private key.");

        string algoName = hostAlgo.Name;
        byte[] pubBlob = hostAlgo.Data;
        // For RSA keys, SSH.NET lists rsa-sha2-512/256 alongside ssh-rsa; prefer ssh-rsa for standard authorized_keys line
        string publicKeyType = algoName.StartsWith("rsa-sha2-", StringComparison.Ordinal) ? "ssh-rsa" : algoName;
        string publicKeyLine = $"{publicKeyType} {Convert.ToBase64String(pubBlob)}";
        string fingerprint = ComputeSha256Fingerprint(pubBlob);

        string algoDisplay = publicKeyType switch
        {
            "ssh-ed25519" => "Ed25519",
            "ssh-rsa" => "RSA",
            "ecdsa-sha2-nistp256" => "ECDSA P-256",
            "ecdsa-sha2-nistp384" => "ECDSA P-384",
            "ecdsa-sha2-nistp521" => "ECDSA P-521",
            _ => publicKeyType
        };

        return new ImportedSshKeyInfo(
            algoDisplay,
            publicKeyLine,
            fingerprint,
            !string.IsNullOrEmpty(passphrase));
    }

    /// <summary>
    /// Computes the standard OpenSSH unpadded Base64 SHA-256 fingerprint (<c>SHA256:...</c>) of a wire-encoded public key blob.
    /// </summary>
    public static string ComputeSha256Fingerprint(byte[] publicKeyBlob)
    {
        byte[] hash = SHA256.HashData(publicKeyBlob);
        return "SHA256:" + Convert.ToBase64String(hash).TrimEnd('=');
    }

    private static GeneratedSshKeyPair GenerateEd25519(string comment, string? passphrase)
    {
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = generator.GenerateKeyPair();

        var priv = (Ed25519PrivateKeyParameters)pair.Private;
        var pub = (Ed25519PublicKeyParameters)pair.Public;

        byte[] pubBytes = pub.GetEncoded();
        byte[] privSeed = priv.GetEncoded();
        byte[] priv64 = new byte[64];
        Buffer.BlockCopy(privSeed, 0, priv64, 0, 32);
        Buffer.BlockCopy(pubBytes, 0, priv64, 32, 32);

        const string keyType = "ssh-ed25519";

        byte[] pubBlob = BuildBlob(w =>
        {
            WriteString(w, keyType);
            WriteBytes(w, pubBytes);
        });

        byte[] privSection = BuildPrivateSection(passphrase, w =>
        {
            WriteString(w, keyType);
            WriteBytes(w, pubBytes);
            WriteBytes(w, priv64);
            WriteString(w, comment);
        });

        CryptographicOperations.ZeroMemory(privSeed);
        CryptographicOperations.ZeroMemory(priv64);

        string privatePem = WrapOpenSshPrivateKey(pubBlob, privSection, passphrase);
        string publicLine = FormatPublicKey(keyType, pubBlob, comment);
        string fingerprint = ComputeSha256Fingerprint(pubBlob);

        return new GeneratedSshKeyPair("Ed25519", publicLine, privatePem, fingerprint, comment, passphrase is not null);
    }

    private static GeneratedSshKeyPair GenerateRsa(int keySizeBits, string display, string comment, string? passphrase)
    {
        using var rsa = RSA.Create(keySizeBits);
        RSAParameters p = rsa.ExportParameters(includePrivateParameters: true);

        const string keyType = "ssh-rsa";

        byte[] pubBlob = BuildBlob(w =>
        {
            WriteString(w, keyType);
            WriteMpInt(w, p.Exponent!);
            WriteMpInt(w, p.Modulus!);
        });

        // OpenSSH RSA private key expects iqmp = q^-1 mod p (RSAParameters.InverseQ is exactly q^-1 mod p)
        byte[] privSection = BuildPrivateSection(passphrase, w =>
        {
            WriteString(w, keyType);
            WriteMpInt(w, p.Modulus!);
            WriteMpInt(w, p.Exponent!);
            WriteMpInt(w, p.D!);
            WriteMpInt(w, p.InverseQ!);
            WriteMpInt(w, p.P!);
            WriteMpInt(w, p.Q!);
            WriteString(w, comment);
        });

        string privatePem = WrapOpenSshPrivateKey(pubBlob, privSection, passphrase);
        string publicLine = FormatPublicKey(keyType, pubBlob, comment);
        string fingerprint = ComputeSha256Fingerprint(pubBlob);

        return new GeneratedSshKeyPair(display, publicLine, privatePem, fingerprint, comment, passphrase is not null);
    }

    private static GeneratedSshKeyPair GenerateEcdsa(
        ECCurve curve,
        string curveName,
        int coordLength,
        string display,
        string comment,
        string? passphrase)
    {
        using var ecdsa = ECDsa.Create(curve);
        ECParameters p = ecdsa.ExportParameters(includePrivateParameters: true);

        string keyType = $"ecdsa-sha2-{curveName}";

        byte[] qUncompressed = new byte[1 + coordLength * 2];
        qUncompressed[0] = 0x04;
        CopyRightAligned(p.Q.X!, qUncompressed.AsSpan(1, coordLength));
        CopyRightAligned(p.Q.Y!, qUncompressed.AsSpan(1 + coordLength, coordLength));

        byte[] pubBlob = BuildBlob(w =>
        {
            WriteString(w, keyType);
            WriteString(w, curveName);
            WriteBytes(w, qUncompressed);
        });

        byte[] privSection = BuildPrivateSection(passphrase, w =>
        {
            WriteString(w, keyType);
            WriteString(w, curveName);
            WriteBytes(w, qUncompressed);
            WriteMpInt(w, p.D!);
            WriteString(w, comment);
        });

        string privatePem = WrapOpenSshPrivateKey(pubBlob, privSection, passphrase);
        string publicLine = FormatPublicKey(keyType, pubBlob, comment);
        string fingerprint = ComputeSha256Fingerprint(pubBlob);

        return new GeneratedSshKeyPair(display, publicLine, privatePem, fingerprint, comment, passphrase is not null);
    }

    private static byte[] BuildPrivateSection(string? passphrase, Action<MemoryStream> writeKeyFields)
    {
        using var ms = new MemoryStream();
        uint checkInt = RandomNumberGenerator.GetInt32(int.MaxValue) is int v ? (uint)v : 0x12345678u;
        WriteUInt32(ms, checkInt);
        WriteUInt32(ms, checkInt);
        writeKeyFields(ms);

        int blockSize = passphrase is not null ? 16 : 8;
        byte pad = 1;
        while (ms.Length % blockSize != 0)
        {
            ms.WriteByte(pad++);
        }

        return ms.ToArray();
    }

    private static string WrapOpenSshPrivateKey(byte[] pubBlob, byte[] privSectionPlain, string? passphrase)
    {
        string cipherName = "none";
        string kdfName = "none";
        byte[] kdfOptions = [];
        byte[] privSectionPayload = privSectionPlain;

        if (!string.IsNullOrEmpty(passphrase))
        {
            cipherName = "aes256-ctr";
            kdfName = "bcrypt";
            const int rounds = 16;
            byte[] salt = RandomNumberGenerator.GetBytes(16);

            kdfOptions = BuildBlob(w =>
            {
                WriteBytes(w, salt);
                WriteUInt32(w, rounds);
            });

            byte[] passBytes = Encoding.UTF8.GetBytes(passphrase);
            byte[] derived = BcryptPbkdf.DeriveKey(passBytes, salt, rounds, 48);
            try
            {
                byte[] aesKey = derived[..32];
                byte[] aesIv = derived[32..48];

                var cipher = new SicBlockCipher(new AesEngine());
                cipher.Init(forEncryption: true, new ParametersWithIV(new KeyParameter(aesKey), aesIv));

                privSectionPayload = new byte[privSectionPlain.Length];
                for (int offset = 0; offset < privSectionPlain.Length; offset += 16)
                {
                    cipher.ProcessBlock(privSectionPlain, offset, privSectionPayload, offset);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passBytes);
                CryptographicOperations.ZeroMemory(derived);
            }
        }

        byte[] fullKeyBlob = BuildBlob(w =>
        {
            w.Write(OpenSshMagic);
            WriteString(w, cipherName);
            WriteString(w, kdfName);
            WriteBytes(w, kdfOptions);
            WriteUInt32(w, 1); // number of keys
            WriteBytes(w, pubBlob);
            WriteBytes(w, privSectionPayload);
        });

        string base64 = Convert.ToBase64String(fullKeyBlob);
        var sb = new StringBuilder();
        sb.AppendLine("-----BEGIN OPENSSH PRIVATE KEY-----");
        for (int i = 0; i < base64.Length; i += 70)
        {
            sb.AppendLine(base64.Substring(i, Math.Min(70, base64.Length - i)));
        }

        sb.AppendLine("-----END OPENSSH PRIVATE KEY-----");
        return sb.ToString();
    }

    private static string FormatPublicKey(string keyType, byte[] pubBlob, string comment)
    {
        string b64 = Convert.ToBase64String(pubBlob);
        return string.IsNullOrWhiteSpace(comment)
            ? $"{keyType} {b64}"
            : $"{keyType} {b64} {comment}";
    }

    private static byte[] BuildBlob(Action<MemoryStream> writer)
    {
        using var ms = new MemoryStream();
        writer(ms);
        return ms.ToArray();
    }

    private static void WriteUInt32(MemoryStream ms, uint value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(buf, value);
        ms.Write(buf);
    }

    private static void WriteString(MemoryStream ms, string value)
    {
        WriteBytes(ms, Encoding.UTF8.GetBytes(value));
    }

    private static void WriteBytes(MemoryStream ms, ReadOnlySpan<byte> bytes)
    {
        WriteUInt32(ms, (uint)bytes.Length);
        ms.Write(bytes);
    }

    private static void WriteMpInt(MemoryStream ms, byte[] unsignedBigEndian)
    {
        // Normalize unsigned big-endian integer using BouncyCastle BigInteger to strip leading zeros
        // and add a leading 0x00 byte if the high bit is set (per RFC 4251 mpint encoding).
        var bi = new BigInteger(1, unsignedBigEndian);
        byte[] bytes = bi.SignValue == 0 ? [] : bi.ToByteArray();
        WriteBytes(ms, bytes);
    }

    private static void CopyRightAligned(byte[] src, Span<byte> dest)
    {
        dest.Clear();
        int copyLen = Math.Min(src.Length, dest.Length);
        src.AsSpan(src.Length - copyLen, copyLen).CopyTo(dest.Slice(dest.Length - copyLen, copyLen));
    }
}
