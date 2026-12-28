package io.github.spannm.jackcess.encrypt.util;

/**
 * Factory for instantiating {@link StreamCipherCompat} instances.  Shields the rest of the library
 * from the bouncycastle StreamCipher API, which changed incompatibly in version 1.51.  Only
 * bouncycastle 1.51 or later is supported.
 * <p>
 * The engine is referenced directly and not looked up by name, so that code shrinkers like R8 do
 * not remove it.
 */
public abstract class StreamCipherFactory {

    /**
     * Creates a new factory instance.
     */
    protected StreamCipherFactory() {
    }

    /**
     * Creates a new RC4 engine.
     *
     * @return a new, uninitialized RC4 engine
     */
    public static StreamCipherCompat newRC4Engine() {
        return new RC4EngineCompat();
    }

    /**
     * Creates a new stream cipher instance.
     *
     * @return a new, uninitialized stream cipher
     */
    public abstract StreamCipherCompat newInstance();
}
