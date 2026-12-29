package io.github.spannm.jackcess.encrypt.impl.office;

import io.github.spannm.jackcess.impl.ByteUtil;
import io.github.spannm.jackcess.impl.PageChannel;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.BufferedBlockCipher;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.params.KeyParameter;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Set;

/**
 * Office encryption provider implementing ECMA-376 "standard encryption" (OC: 2.3.4.5 and
 * following), i.e. AES in ECB mode with a SHA-1 based key derivation using 50000 hash iterations.
 * The subclass {@link NonStandardEncryptionProvider} reuses this implementation without the hash
 * iterations.
 */
public class ECMAStandardEncryptionProvider extends BlockCipherProvider {

    private static final Set<EncryptionHeader.CryptoAlgorithm> VALID_CRYPTO_ALGOS = EnumSet.of(
        EncryptionHeader.CryptoAlgorithm.AES_128, EncryptionHeader.CryptoAlgorithm.AES_192, EncryptionHeader.CryptoAlgorithm.AES_256);
    private static final Set<EncryptionHeader.HashAlgorithm>   VALID_HASH_ALGOS   = EnumSet.of(EncryptionHeader.HashAlgorithm.SHA1);
    private static final int                                   HASH_ITERATIONS    = 50000;

    private final int                                          hashIterations;
    private final EncryptionHeader                             header;
    private final EncryptionVerifier                           verifier;
    private byte[]                                             pwdBytes;
    private byte[]                                             baseHash;
    private final int                                          encKeyByteSize;

    /**
     * Creates a new provider using the standard number of hash iterations.
     *
     * @param channel the page channel of the database being opened
     * @param encodingKey the encoding key read from the database header
     * @param encProvBuf buffer positioned at the encryption provider info
     * @param password the password bytes (UTF-16LE encoded)
     * @throws IOException if the encryption info could not be read
     */
    public ECMAStandardEncryptionProvider(PageChannel channel, byte[] encodingKey, ByteBuffer encProvBuf, byte[] password) throws IOException {
        this(channel, encodingKey, encProvBuf, password, HASH_ITERATIONS);
    }

    /**
     * Creates a new provider using the given number of hash iterations.
     *
     * @param channel the page channel of the database being opened
     * @param encodingKey the encoding key read from the database header
     * @param encProvBuf buffer positioned at the encryption provider info
     * @param password the password bytes (UTF-16LE encoded)
     * @param hashIterations the number of key derivation hash iterations
     * @throws io.github.spannm.jackcess.encrypt.InvalidCryptoConfigurationException if the
     *             encryption info does not describe a valid AES/SHA-1 configuration
     */
    protected ECMAStandardEncryptionProvider(PageChannel channel, byte[] encodingKey, ByteBuffer encProvBuf, byte[] password, int hashIterations) {
        super(channel, encodingKey);

        this.hashIterations = hashIterations;

        // OC: 2.3.4.6
        header = EncryptionHeader.read(encProvBuf, VALID_CRYPTO_ALGOS, VALID_HASH_ALGOS);

        verifier = new EncryptionVerifier(encProvBuf, header.getCryptoAlgorithm());

        // OC: 2.3.4.7 (part 1) - deferred to getBaseHash(), computed lazily on
        // first actual use rather than here, since this class is subclassed
        // (NonStandardEncryptionProvider) and calling the overridable getDigest()
        // from the constructor is not safe until the subclass is fully initialized
        pwdBytes = password;
        encKeyByteSize = bits2bytes(header.getKeySize());
    }

    @Override
    protected Digest initDigest() {
        return new SHA1Digest();
    }

    @Override
    @SuppressWarnings("deprecation")
    protected BlockCipher initCipher() {
        return new AESEngine();
    }

    @Override
    protected KeyParameter computeCipherParams(int pageNumber) {
        // when actually decrypting pages, we incorporate the "encoding key"
        return computeEncryptionKey(getEncodingKey(pageNumber));
    }

    @Override
    protected boolean verifyPassword(byte[] password) {

        // OC: 2.3.4.9
        BufferedBlockCipher cipher = decryptInit(getBlockCipher(), computeEncryptionKey(int2bytes(0)));

        byte[] lverifier = decryptBytes(cipher, verifier.getEncryptedVerifier());
        byte[] lverifierHash = fixToLength(decryptBytes(cipher, verifier.getEncryptedVerifierHash()), verifier.getVerifierHashSize());

        byte[] ltestHash = fixToLength(hash(getDigest(), lverifier), verifier.getVerifierHashSize());

        return Arrays.equals(lverifierHash, ltestHash);
    }

    private byte[] getBaseHash() {
        if (baseHash == null) {
            baseHash = hash(getDigest(), verifier.getSalt(), pwdBytes);
            pwdBytes = null;
        }
        return baseHash;
    }

    private KeyParameter computeEncryptionKey(byte[] blockBytes) {
        byte[] encKey = cryptDeriveKey(getBaseHash(), blockBytes, encKeyByteSize);
        return new KeyParameter(encKey);
    }

    private byte[] cryptDeriveKey(byte[] hashBytes, byte[] blockBytes, int keyByteLen) {
        Digest digest = getDigest();

        // OC: 2.3.4.7 (after part 1)
        byte[] iterHash = iterateHash(hashBytes, hashIterations);

        byte[] finalHash = hash(digest, iterHash, blockBytes);

        byte[] x1 = hash(digest, genXBytes(finalHash, 0x36));
        byte[] x2 = hash(digest, genXBytes(finalHash, 0x5C));

        return fixToLength(ByteUtil.concat(x1, x2), keyByteLen);
    }

    private static byte[] genXBytes(byte[] finalHash, int code) {
        byte[] x = fill(new byte[64], code);

        for (int i = 0; i < finalHash.length; ++i) {
            x[i] ^= finalHash[i];
        }

        return x;
    }

}
