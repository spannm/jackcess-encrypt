package io.github.spannm.jackcess.encrypt.impl.office;

import io.github.spannm.jackcess.encrypt.InvalidCryptoConfigurationException;
import io.github.spannm.jackcess.encrypt.model.CTDataIntegrity;
import io.github.spannm.jackcess.encrypt.model.CTEncryption;
import io.github.spannm.jackcess.encrypt.model.CTKeyData;
import io.github.spannm.jackcess.encrypt.model.CTKeyEncryptor;
import io.github.spannm.jackcess.encrypt.model.CTKeyEncryptors;
import io.github.spannm.jackcess.encrypt.model.cert.CTCertificateKeyEncryptor;
import io.github.spannm.jackcess.encrypt.model.cert.STCertificateKeyEncryptorUri;
import io.github.spannm.jackcess.encrypt.model.password.CTPasswordKeyEncryptor;
import io.github.spannm.jackcess.encrypt.model.password.STPasswordKeyEncryptorUri;
import io.github.spannm.jackcess.util.StringUtil;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.EntityResolver;
import org.xml.sax.InputSource;

import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

/**
 * Parser for the xml encryption descriptor of agile encryption (OC: 2.3.4.10).  Builds the
 * {@code io.github.spannm.jackcess.encrypt.model} objects from the xml using a plain, securely
 * configured DOM parser (external entities and DTDs disabled), so that no JAXB runtime is required
 * at runtime even though the model classes were generated from the corresponding schemas.
 */
public final class XmlEncryptionParser {
    private static final Logger         LOGGER                   = Logger.getLogger(XmlEncryptionParser.class.getName());

    private static final String         ENC_NS                   = "http://schemas.microsoft.com/office/2006/encryption";
    private static final String         PWD_NS                   = "http://schemas.microsoft.com/office/2006/keyEncryptor/password";
    private static final String         CERT_NS                  = "http://schemas.microsoft.com/office/2006/keyEncryptor/certificate";

    private static final Base64.Decoder B64_DEC                  = Base64.getDecoder();

    private static final EntityResolver IGNORING_ENTITY_RESOLVER =
            (publicId, systemId) -> new InputSource(new StringReader(""));

    private XmlEncryptionParser() {
    }

    /**
     * Parses the given xml encryption descriptor.
     *
     * @param xmlBytes the raw xml bytes taken from the database header
     * @return the parsed encryption descriptor
     * @throws InvalidCryptoConfigurationException if the xml is malformed or does not describe an
     *             office encryption configuration
     */
    public static CTEncryption parseEncryptionDescriptor(byte[] xmlBytes) {
        try {
            Document doc = newBuilder().parse(new ByteArrayInputStream(xmlBytes));

            Element encryptionEl = doc.getDocumentElement();
            if (!"encryption".equals(encryptionEl.getLocalName()) || !ENC_NS.equals(encryptionEl.getNamespaceURI())) {
                throw new InvalidCryptoConfigurationException("Unexpected xml config " + encryptionEl.getTagName());
            }

            return parseEncryption(encryptionEl);

        } catch (InvalidCryptoConfigurationException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new InvalidCryptoConfigurationException("Failed parsing encryption descriptor", ex);
        }
    }

    private static CTEncryption parseEncryption(Element encryptionEl) {
        CTEncryption encryption = new CTEncryption();

        encryption.setKeyData(parseKeyData(getElement(encryptionEl, "keyData", ENC_NS, true)));
        encryption.setDataIntegrity(parseDataIntegrity(getElement(encryptionEl, "dataIntegrity", ENC_NS, false)));
        encryption.setKeyEncryptors(parseKeyEncryptors(getElement(encryptionEl, "keyEncryptors", ENC_NS, true)));

        return encryption;
    }

    private static CTKeyData parseKeyData(Element keyDataEl) {
        CTKeyData keyData = new CTKeyData();

        keyData.setSaltSize(getLongAttribute(keyDataEl, "saltSize"));
        keyData.setBlockSize(getLongAttribute(keyDataEl, "blockSize"));
        keyData.setKeyBits(getLongAttribute(keyDataEl, "keyBits"));
        keyData.setHashSize(getLongAttribute(keyDataEl, "hashSize"));
        keyData.setCipherAlgorithm(getStringAttribute(keyDataEl, "cipherAlgorithm"));
        keyData.setCipherChaining(getStringAttribute(keyDataEl, "cipherChaining"));
        keyData.setHashAlgorithm(getStringAttribute(keyDataEl, "hashAlgorithm"));
        keyData.setSaltValue(getBase64Attribute(keyDataEl, "saltValue"));

        return keyData;
    }

    private static CTDataIntegrity parseDataIntegrity(Element dataIntegrityEl) {
        if (dataIntegrityEl == null) {
            return null;
        }

        CTDataIntegrity dataIntegrity = new CTDataIntegrity();

        dataIntegrity.setEncryptedHmacKey(getBase64Attribute(dataIntegrityEl, "encryptedHmacKey"));
        dataIntegrity.setEncryptedHmacValue(getBase64Attribute(dataIntegrityEl, "encryptedHmacValue"));

        return dataIntegrity;
    }

    private static CTKeyEncryptors parseKeyEncryptors(Element keyEncryptorsEl) {
        CTKeyEncryptors keyEncryptors = new CTKeyEncryptors();

        for (Element encryptor : getElements(keyEncryptorsEl, "keyEncryptor", ENC_NS)) {
            keyEncryptors.getKeyEncryptor().add(parseKeyEncryptor(encryptor));
        }

        return keyEncryptors;
    }

    private static CTKeyEncryptor parseKeyEncryptor(Element keyEncryptorEl) {
        CTKeyEncryptor keyEncryptor = new CTKeyEncryptor();

        String typeUri = getStringAttribute(keyEncryptorEl, "uri");
        keyEncryptor.setUri(typeUri);

        Object encryptor;
        if (STPasswordKeyEncryptorUri.HTTP_SCHEMAS_MICROSOFT_COM_OFFICE_2006_KEY_ENCRYPTOR_PASSWORD.value().equals(typeUri)) {
            encryptor = parsePasswordKeyEncryptor(keyEncryptorEl);
        } else if (STCertificateKeyEncryptorUri.HTTP_SCHEMAS_MICROSOFT_COM_OFFICE_2006_KEY_ENCRYPTOR_CERTIFICATE.value().equals(typeUri)) {
            encryptor = parseCertificateKeyEncryptor(keyEncryptorEl);
        } else {
            throw createException("Unexpected xml config ", typeUri, keyEncryptorEl);
        }

        keyEncryptor.setAny(encryptor);

        return keyEncryptor;
    }

    private static CTPasswordKeyEncryptor parsePasswordKeyEncryptor(Element parentEl) {
        Element pwdEncryptorEl = getElement(parentEl, "encryptedKey", PWD_NS, true);

        CTPasswordKeyEncryptor pwdEncryptor = new CTPasswordKeyEncryptor();

        pwdEncryptor.setSaltSize(getLongAttribute(pwdEncryptorEl, "saltSize"));
        pwdEncryptor.setBlockSize(getLongAttribute(pwdEncryptorEl, "blockSize"));
        pwdEncryptor.setKeyBits(getLongAttribute(pwdEncryptorEl, "keyBits"));
        pwdEncryptor.setHashSize(getLongAttribute(pwdEncryptorEl, "hashSize"));
        pwdEncryptor.setCipherAlgorithm(getStringAttribute(pwdEncryptorEl, "cipherAlgorithm"));
        pwdEncryptor.setCipherChaining(getStringAttribute(pwdEncryptorEl, "cipherChaining"));
        pwdEncryptor.setHashAlgorithm(getStringAttribute(pwdEncryptorEl, "hashAlgorithm"));
        pwdEncryptor.setSaltValue(getBase64Attribute(pwdEncryptorEl, "saltValue"));
        pwdEncryptor.setSpinCount(getLongAttribute(pwdEncryptorEl, "spinCount"));
        pwdEncryptor.setEncryptedVerifierHashInput(getBase64Attribute(pwdEncryptorEl, "encryptedVerifierHashInput"));
        pwdEncryptor.setEncryptedVerifierHashValue(getBase64Attribute(pwdEncryptorEl, "encryptedVerifierHashValue"));
        pwdEncryptor.setEncryptedKeyValue(getBase64Attribute(pwdEncryptorEl, "encryptedKeyValue"));

        return pwdEncryptor;
    }

    private static CTCertificateKeyEncryptor parseCertificateKeyEncryptor(Element parentEl) {
        Element certEncryptorEl = getElement(parentEl, "encryptedKey", CERT_NS, true);

        CTCertificateKeyEncryptor certEncryptor = new CTCertificateKeyEncryptor();

        certEncryptor.setEncryptedKeyValue(getBase64Attribute(certEncryptorEl, "encryptedKeyValue"));
        certEncryptor.setX509Certificate(getBase64Attribute(certEncryptorEl, "x509Certificate"));
        certEncryptor.setCertVerifier(getBase64Attribute(certEncryptorEl, "certVerifier"));

        return certEncryptor;
    }

    private static Element getElement(Element parentEl, String localName, String ns, boolean required) {
        NodeList list = parentEl.getElementsByTagNameNS(ns, localName);
        if ((list != null) && (list.getLength() > 0)) {
            return (Element) list.item(0);
        }
        if (!required) {
            return null;
        }
        throw createException(localName, parentEl);
    }

    private static List<Element> getElements(Element parentEl, String localName, String ns) {
        NodeList list = parentEl.getElementsByTagNameNS(ns, localName);
        List<Element> els = new ArrayList<>();
        for (int i = 0; list != null && i < list.getLength(); ++i) {
            els.add((Element) list.item(i));
        }
        return els;
    }

    private static long getLongAttribute(Element el, String localName) {
        String attrValue = el.getAttribute(localName);
        if (StringUtil.isBlank(attrValue)) {
            throw createException(localName, el);
        }
        return Long.parseLong(attrValue.trim());
    }

    private static String getStringAttribute(Element el, String localName) {
        String attrValue = el.getAttribute(localName);
        if (StringUtil.isBlank(attrValue)) {
            throw createException(localName, el);
        }
        return attrValue;
    }

    private static byte[] getBase64Attribute(Element el, String localName) {
        String attrValue = el.getAttribute(localName);
        if (StringUtil.isBlank(attrValue)) {
            throw createException(localName, el);
        }
        return B64_DEC.decode(attrValue);
    }

    private static DocumentBuilder newBuilder() throws ParserConfigurationException {
        return newBuilder(DocumentBuilderFactory.newInstance());
    }

    /**
     * Configures the given factory with secure DOM defaults and creates a new {@link DocumentBuilder}.
     *
     * @param factory the factory to configure
     * @return a configured document builder
     * @throws ParserConfigurationException if the factory cannot create a document builder
     */
    static DocumentBuilder newBuilder(DocumentBuilderFactory factory) throws ParserConfigurationException {
        maybeSetFeature(factory, XMLConstants.FEATURE_SECURE_PROCESSING, true);
        maybeSetAttribute(factory, XMLConstants.ACCESS_EXTERNAL_DTD, "");
        maybeSetAttribute(factory, XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
        maybeSetXIncludeAware(factory, false);
        factory.setExpandEntityReferences(false);
        factory.setIgnoringComments(true);
        factory.setCoalescing(true);
        factory.setNamespaceAware(true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.setEntityResolver(IGNORING_ENTITY_RESOLVER);
        return builder;
    }

    /**
     * Sets a feature on the factory, logging a warning if the parser does not support it.
     *
     * @param factory the factory to configure
     * @param featureName the feature URI
     * @param value the feature value to set
     */
    private static void maybeSetFeature(DocumentBuilderFactory factory, String featureName, boolean value) {
        try {
            factory.setFeature(featureName, value);
        } catch (ParserConfigurationException ex) {
            LOGGER.log(Level.WARNING, "Xml parser does not support feature {0}", featureName);
        }
    }

    private static void maybeSetAttribute(DocumentBuilderFactory factory, String propName, String propValue) {
        try {
            factory.setAttribute(propName, propValue);
        } catch (IllegalArgumentException ex) {
            LOGGER.log(Level.WARNING, "Xml parser does not support property {0}", propName);
        }
    }

    /**
     * Sets XInclude awareness on the factory, logging at {@link Level#FINE} if unsupported.
     *
     * @param factory the factory to configure
     * @param state whether XInclude processing should be enabled
     */
    private static void maybeSetXIncludeAware(DocumentBuilderFactory factory, boolean state) {
        try {
            factory.setXIncludeAware(state);
        } catch (UnsupportedOperationException ex) {
            LOGGER.log(Level.FINE, "Xml parser does not support XInclude configuration");
        }
    }

    private static InvalidCryptoConfigurationException createException(String localName, Element el) {
        return createException("Could not find xml config ", localName, el);
    }

    private static InvalidCryptoConfigurationException createException(String context, String localName, Element el) {
        return new InvalidCryptoConfigurationException(context + localName + " under " + el.getTagName());
    }

}
