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
        public void setAttribute(String _name, Object _value) {
            throw new IllegalArgumentException(_name + "=" + _value);
        }

        @Override
        public Object getAttribute(String _name) {
            return delegate.getAttribute(_name);
        }

        @Override
        public void setFeature(String _name, boolean _value) throws ParserConfigurationException {
            if (XMLConstants.FEATURE_SECURE_PROCESSING.equals(_name)) {
                throw new ParserConfigurationException(_name);
            }
            delegate.setFeature(_name, _value);
        }

        @Override
        public boolean getFeature(String _name) throws ParserConfigurationException {
            return delegate.getFeature(_name);
        }

        @Override
        public void setXIncludeAware(boolean _state) {
            throw new UnsupportedOperationException("setXIncludeAware(" + _state + ")");
        }

        @Override
        public void setExpandEntityReferences(boolean _expandEntityRef) {
            delegate.setExpandEntityReferences(_expandEntityRef);
        }

        @Override
        public void setIgnoringComments(boolean _ignoreComments) {
            delegate.setIgnoringComments(_ignoreComments);
        }

        @Override
        public void setCoalescing(boolean _coalescing) {
            delegate.setCoalescing(_coalescing);
        }

        @Override
        public void setNamespaceAware(boolean _awareness) {
            delegate.setNamespaceAware(_awareness);
        }
    }
}
