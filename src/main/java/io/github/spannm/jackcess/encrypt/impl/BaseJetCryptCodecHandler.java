package io.github.spannm.jackcess.encrypt.impl;

import io.github.spannm.jackcess.impl.PageChannel;
import org.bouncycastle.crypto.StreamCipher;
import org.bouncycastle.crypto.engines.RC4Engine;

import java.nio.ByteBuffer;

/**
 * Base CodecHandler support for Jet RC4 encryption based CodecHandlers.  Handles page
 * encoding/decoding with a lazily created RC4 engine and skips pages outside the encrypted page
 * range reported by {@link #getMaxEncodedPage()}.
 */
public abstract class BaseJetCryptCodecHandler extends BaseCryptCodecHandler {
    private StreamCipher engine;

    /**
     * Creates a new handler for the given page channel.
     *
     * @param channel the page channel of the database being read or written
     * @param encodingKey the database specific encoding key, may be {@code null}
     */
    protected BaseJetCryptCodecHandler(PageChannel channel, byte[] encodingKey) {
        super(channel, encodingKey);
    }

    @Override
    public boolean canEncodePartialPage() {
        // RC4 ciphers are not influenced by the page contents, so we can easily
        // encode part of the buffer.
        return true;
    }

    @Override
    public boolean canDecodeInline() {
        // RC4 ciphers can decode on top of the input buffer
        return true;
    }

    @Override
    protected final StreamCipher getStreamCipher() {
        if (engine == null) {
            engine = new RC4Engine();
        }
        return engine;
    }

    @Override
    public void decodePage(ByteBuffer inPage, ByteBuffer outPage, int pageNumber) {
        if (!isEncryptedPage(pageNumber)) {
            // not encoded
            return;
        }

        streamDecrypt(inPage, pageNumber);
    }

    @Override
    public ByteBuffer encodePage(ByteBuffer buffer, int pageNumber, int pageOffset) {
        if (!isEncryptedPage(pageNumber)) {
            // not encoded
            return buffer;
        }

        return streamEncrypt(buffer, pageNumber, pageOffset);
    }

    private boolean isEncryptedPage(int pageNumber) {
        return pageNumber > 0 && pageNumber <= getMaxEncodedPage();
    }

    /**
     * Returns the number of the last encrypted page.  Pages beyond this number (and the header
     * page 0) are stored unencrypted.
     *
     * @return the highest page number which is encrypted
     */
    protected abstract int getMaxEncodedPage();
}
