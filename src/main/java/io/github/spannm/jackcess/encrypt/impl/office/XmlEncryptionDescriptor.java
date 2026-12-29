package io.github.spannm.jackcess.encrypt.impl.office;

import io.github.spannm.jackcess.encrypt.InvalidCryptoConfigurationException;
import io.github.spannm.jackcess.encrypt.model.CTEncryption;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.StreamCipher;
import org.bouncycastle.crypto.digests.MD2Digest;
import org.bouncycastle.crypto.digests.MD4Digest;
import org.bouncycastle.crypto.digests.MD5Digest;
import org.bouncycastle.crypto.digests.RIPEMD128Digest;
import org.bouncycastle.crypto.digests.RIPEMD160Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.WhirlpoolDigest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.engines.DESEngine;
import org.bouncycastle.crypto.engines.DESedeEngine;
import org.bouncycastle.crypto.engines.RC2Engine;
import org.bouncycastle.crypto.engines.RC4Engine;
import org.bouncycastle.crypto.modes.AEADBlockCipher;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.modes.CCMBlockCipher;
import org.bouncycastle.crypto.modes.CFBBlockCipher;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

import java.util.Locale;
import java.util.function.Supplier;

/**
 * Utility for working with the xml encryption descriptor of agile encryption (OC: 2.3.4.10).
 * Parsing is delegated to {@link XmlEncryptionParser}; this class additionally maps the algorithm
 * names used in the descriptor onto the matching bouncycastle digests, block ciphers and chaining
 * modes.  Where bouncycastle offers no direct equivalent (RC4 as a "block" cipher, ECB and AEAD
 * chaining modes), thin adapter implementations are provided here.
 */
@SuppressWarnings("deprecation")
public final class XmlEncryptionDescriptor {
    // this value doesn't matter, just multiple of 2
    private static final int STREAM_CIPHER_BLOCK_SIZE = 16;

    /** the cipher algorithms which may be named by an xml encryption descriptor */
    public enum CipherAlgorithm {
        /** AES */
        AES(AESEngine::new),
        /** RC2 */
        RC2(RC2Engine::new),
        /** RC4, adapted to the block cipher api */
        RC4(RC4BlockCipher::new),
        /** DES */
        DES(DESEngine::new),
        // DESX,
        /** triple DES */
        _3DES(DESedeEngine::new),
        /** triple DES with a 112 bit key */
        _3DES112(DESedeEngine::new);

        @SuppressWarnings("ImmutableEnumChecker") // only stateless constructor references
        private final Supplier<BlockCipher> blockCipherSupplier;

        CipherAlgorithm(Supplier<BlockCipher> blockCipherSupplier) {
            this.blockCipherSupplier = blockCipherSupplier;
        }

        /**
         * Returns a new, uninitialized cipher instance for this algorithm.
         *
         * @return a new, uninitialized cipher instance for this algorithm
         */
        public BlockCipher initBlockCipher() {
            return blockCipherSupplier.get();
        }
    }

    /** the cipher chaining modes which may be named by an xml encryption descriptor */
    public enum CipherChaining {
        /** cipher block chaining */
        CHAININGMODECBC {
            @Override
            public BlockCipher initChainingMode(BlockCipher baseCipher) {
                return new CBCBlockCipher(baseCipher);
            }
        },
        /** cipher feedback */
        CHAININGMODECFB {
            @Override
            public BlockCipher initChainingMode(BlockCipher baseCipher) {
                return new CFBBlockCipher(baseCipher, 8);
            }
        },
        /** counter with CBC-MAC */
        CHAININGMODECCM {
            @Override
            public BlockCipher initChainingMode(BlockCipher baseCipher) {
                return new AEADBlockCipherAdapter(new CCMBlockCipher(baseCipher));
            }
        },
        /** Galois/counter mode */
        CHAININGMODEGCM {
            @Override
            public BlockCipher initChainingMode(BlockCipher baseCipher) {
                return new AEADBlockCipherAdapter(new GCMBlockCipher(baseCipher));
            }
        },
        /** electronic codebook (no chaining) */
        CHAININGMODEECB {
            @Override
            public BlockCipher initChainingMode(BlockCipher baseCipher) {
                return new ECBBlockCipher(baseCipher);
            }
        };

        /**
         * Wraps the given cipher in this chaining mode.
         *
         * @param baseCipher the base cipher
         * @return the cipher with the chaining mode applied
         */
        public abstract BlockCipher initChainingMode(BlockCipher baseCipher);
    }

    /** the hash algorithms which may be named by an xml encryption descriptor */
    public enum HashAlgorithm {
        /** SHA-1 */
        SHA1(SHA1Digest::new),
        /** SHA-256 */
        SHA256(SHA256Digest::new),
        /** SHA-384 */
        SHA384(SHA384Digest::new),
        /** SHA-512 */
        SHA512(SHA512Digest::new),
        /** MD5 */
        MD5(MD5Digest::new),
        /** MD4 */
        MD4(MD4Digest::new),
        /** MD2 */
        MD2(MD2Digest::new),
        /** RIPEMD-128 */
        RIPEMD128(RIPEMD128Digest::new),
        /** RIPEMD-160 */
        RIPEMD160(RIPEMD160Digest::new),
        /** Whirlpool */
        WHIRLPOOL(WhirlpoolDigest::new);

        @SuppressWarnings("ImmutableEnumChecker") // only stateless constructor references
        private final Supplier<Digest> digestSupplier;

        HashAlgorithm(Supplier<Digest> digestSupplier) {
            this.digestSupplier = digestSupplier;
        }

        /**
         * Returns a new digest instance for this algorithm.
         *
         * @return a new digest instance for this algorithm
         */
        public Digest initDigest() {
            return digestSupplier.get();
        }
    }

    private XmlEncryptionDescriptor() {
    }

    /**
     * Parses the given xml encryption descriptor.
     *
     * @param xmlBytes the raw xml bytes taken from the database header
     * @return the parsed encryption descriptor
     * @throws InvalidCryptoConfigurationException if the descriptor could not be parsed
     */
    public static CTEncryption parseEncryptionDescriptor(byte[] xmlBytes) {
        return XmlEncryptionParser.parseEncryptionDescriptor(xmlBytes);
    }

    private static CipherAlgorithm getAlgorithm(String str) {
        return parseEnum(str, CipherAlgorithm.class);
    }

    private static CipherChaining getChaining(String str) {
        return parseEnum(str, CipherChaining.class);
    }

    private static HashAlgorithm getHash(String str) {
        return parseEnum(str, HashAlgorithm.class);
    }

    /**
     * Creates the digest named by the given descriptor value.
     *
     * @param str the hash algorithm name as found in the encryption descriptor
     * @return a new digest instance
     * @throws InvalidCryptoConfigurationException if the algorithm is not supported
     */
    public static Digest initDigest(String str) {
        return getHash(str).initDigest();
    }

    /**
     * Creates the cipher named by the given descriptor values.
     *
     * @param cipherStr the cipher algorithm name as found in the encryption descriptor
     * @param chainStr the cipher chaining name as found in the encryption descriptor
     * @return a new cipher instance with the chaining mode applied
     * @throws InvalidCryptoConfigurationException if the algorithm or chaining mode is not
     *             supported
     */
    public static BlockCipher initCipher(String cipherStr, String chainStr) {
        return getChaining(chainStr).initChainingMode(getAlgorithm(cipherStr).initBlockCipher());
    }

    @SuppressWarnings("PMD.ParameterAssignment")
    private static <E extends Enum<E>> E parseEnum(String str, Class<E> enumClazz) {
        String origStr = str;
        // massage the enum str a bit to be a valid enum
        str = str.trim().toUpperCase(Locale.ROOT).replaceAll("[-_]", "");
        if (!str.isEmpty() && Character.isDigit(str.charAt(0))) {
            str = '_' + str;
        }
        try {
            return Enum.valueOf(enumClazz, str);
        } catch (IllegalArgumentException ex) {
            throw new InvalidCryptoConfigurationException("Unsupported encryption parameter: " + origStr);
        }
    }

    private static final class AEADBlockCipherAdapter implements BlockCipher {
        private final AEADBlockCipher cipher;

        private AEADBlockCipherAdapter(AEADBlockCipher cipher) {
            this.cipher = cipher;
        }

        @Override
        public String getAlgorithmName() {
            return cipher.getAlgorithmName();
        }

        @Override
        public int getBlockSize() {
            return cipher.getUnderlyingCipher().getBlockSize();
        }

        @Override
        public void init(boolean forEncryption, CipherParameters params) {
            cipher.init(forEncryption, params);
        }

        @Override
        public int processBlock(byte[] in, int inOff, byte[] out, int outOff) {
            return cipher.processBytes(in, inOff, getBlockSize(), out, outOff);
        }

        @Override
        public void reset() {
            cipher.reset();
        }
    }

    private static final class ECBBlockCipher implements BlockCipher {
        private final BlockCipher cipher;

        private ECBBlockCipher(BlockCipher cipher) {
            this.cipher = cipher;
        }

        @Override
        public String getAlgorithmName() {
            return cipher.getAlgorithmName();
        }

        @Override
        public int getBlockSize() {
            return cipher.getBlockSize();
        }

        @Override
        public void init(boolean forEncryption, CipherParameters params) {
            if (params instanceof ParametersWithIV) {
                cipher.init(forEncryption, ((ParametersWithIV) params).getParameters());
            } else if (params instanceof KeyParameter) {
                cipher.init(forEncryption, params);
            } else {
                throw new IllegalArgumentException("invalid parameters passed to ECB");
            }
        }

        @Override
        public int processBlock(byte[] in, int inOff, byte[] out, int outOff) {
            return cipher.processBlock(in, inOff, out, outOff);
        }

        @Override
        public void reset() {
            cipher.reset();
        }
    }

    static class BlockCipherAdapter implements BlockCipher {
        private final StreamCipher cipher;

        private BlockCipherAdapter(StreamCipher cipher) {
            this.cipher = cipher;
        }

        @Override
        public String getAlgorithmName() {
            return cipher.getAlgorithmName();
        }

        @Override
        public int getBlockSize() {
            return STREAM_CIPHER_BLOCK_SIZE;
        }

        @Override
        public void init(boolean forEncryption, CipherParameters params) {
            if (params instanceof ParametersWithIV) {
                cipher.init(forEncryption, ((ParametersWithIV) params).getParameters());
            } else if (params instanceof KeyParameter) {
                cipher.init(forEncryption, params);
            } else {
                throw new IllegalArgumentException("invalid parameters passed to " + getAlgorithmName());
            }
        }

        @Override
        public int processBlock(byte[] in, int inOff, byte[] out, int outOff) {
            cipher.processBytes(in, inOff, STREAM_CIPHER_BLOCK_SIZE, out, outOff);
            return STREAM_CIPHER_BLOCK_SIZE;
        }

        @Override
        public void reset() {
            cipher.reset();
        }
    }

    /** an RC4 engine exposed through the bouncycastle block cipher api */
    public static final class RC4BlockCipher extends BlockCipherAdapter {
        /**
         * Creates a new RC4 cipher.
         */
        public RC4BlockCipher() {
            super(new RC4Engine());
        }
    }

}
