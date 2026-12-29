package io.github.spannm.jackcess.encrypt.impl.office;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

final class XmlEncryptionParserTest {

    private static final String ENC_NS = "http://schemas.microsoft.com/office/2006/encryption";

    @Test
    void newBuilderFallsBackWhenSecureProcessingAndXIncludeAreUnsupported() throws Exception {
        AndroidLikeDocumentBuilderFactory factory = new AndroidLikeDocumentBuilderFactory();

        DocumentBuilder builder = XmlEncryptionParser.newBuilder(factory);

        assertThat(builder.isNamespaceAware()).isTrue();
        assertThat(factory.delegate.isExpandEntityReferences()).isFalse();
        assertThat(factory.delegate.isIgnoringComments()).isTrue();
        assertThat(factory.delegate.isCoalescing()).isTrue();
        assertThat(factory.delegate.isNamespaceAware()).isTrue();

        String xml = "<encryption xmlns=\"" + ENC_NS + "\"/>";
        Document doc = builder.parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        assertThat(doc.getDocumentElement().getLocalName()).isEqualTo("encryption");
        assertThat(doc.getDocumentElement().getNamespaceURI()).isEqualTo(ENC_NS);
    }

    @Test
    void newBuilderKeepsIgnoringEntityResolverWhenFallingBack() throws Exception {
        AndroidLikeDocumentBuilderFactory factory = new AndroidLikeDocumentBuilderFactory();
        DocumentBuilder builder = XmlEncryptionParser.newBuilder(factory);

        String xml = "<!DOCTYPE encryption SYSTEM \"http://127.0.0.1:1/unused.dtd\">"
                + "<encryption xmlns=\"" + ENC_NS + "\"/>";
        Document doc = builder.parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));

        assertThat(doc.getDocumentElement().getLocalName()).isEqualTo("encryption");
        assertThat(doc.getDocumentElement().getNamespaceURI()).isEqualTo(ENC_NS);
    }

    private static final class AndroidLikeDocumentBuilderFactory extends DocumentBuilderFactory {
        private final DocumentBuilderFactory delegate = DocumentBuilderFactory.newInstance();

        @Override
        public DocumentBuilder newDocumentBuilder() throws ParserConfigurationException {
            return delegate.newDocumentBuilder();
        }

        @Override
        public void setAttribute(String name, Object value) {
            throw new IllegalArgumentException(name + "=" + value);
        }

        @Override
        public Object getAttribute(String name) {
            return delegate.getAttribute(name);
        }

        @Override
        public void setFeature(String name, boolean value) throws ParserConfigurationException {
            if (XMLConstants.FEATURE_SECURE_PROCESSING.equals(name)) {
                throw new ParserConfigurationException(name);
            }
            delegate.setFeature(name, value);
        }

        @Override
        public boolean getFeature(String name) throws ParserConfigurationException {
            return delegate.getFeature(name);
        }

        @Override
        public void setXIncludeAware(boolean state) {
            throw new UnsupportedOperationException("setXIncludeAware(" + state + ")");
        }

        @Override
        public void setExpandEntityReferences(boolean expandEntityRef) {
            delegate.setExpandEntityReferences(expandEntityRef);
        }

        @Override
        public void setIgnoringComments(boolean ignoreComments) {
            delegate.setIgnoringComments(ignoreComments);
        }

        @Override
        public void setCoalescing(boolean coalescing) {
            delegate.setCoalescing(coalescing);
        }

        @Override
        public void setNamespaceAware(boolean awareness) {
            delegate.setNamespaceAware(awareness);
        }
    }
}
