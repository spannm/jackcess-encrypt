<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/banner/banner-dark.svg">
    <img src=".github/banner/banner.svg" width="600" alt="Jackcess Encrypt">
  </picture>
</div>

<p align="center">Encryption Support for Jackcess</p>

<div align="center">
  <a href="https://central.sonatype.com/artifact/io.github.spannm/jackcess-encrypt"><img src="https://img.shields.io/maven-central/v/io.github.spannm/jackcess-encrypt?label=Maven%20Central&style=flat-square" alt="Maven Central Version"></a>
  <a href="https://github.com/spannm/jackcess-encrypt/stargazers"><img src="https://img.shields.io/github/stars/spannm/jackcess-encrypt?logo=github&label=&logoColor=white&labelColor=555555&color=007ec6&style=flat-square" alt="GitHub Stars"></a>
  <a href="https://github.com/spannm/jackcess-encrypt/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/spannm/jackcess-encrypt/ci.yml?label=Build&style=flat-square" alt="GitHub Actions Workflow Status"></a>
  <br>
  <a href="https://javadoc.io/doc/io.github.spannm/jackcess-encrypt"><img src="https://javadoc.io/badge2/io.github.spannm/jackcess-encrypt/javadoc.svg?style=flat-square" alt="Javadoc"></a>
</div>

<p style="height: 20px;">&nbsp;</p>

**Jackcess Encrypt** is an add-on library for [**Jackcess**](https://github.com/spannm/jackcess), the pure Java API for Microsoft Access databases. It adds support for reading and writing encrypted/password-protected `.mdb`, `.accdb` and Microsoft Money (`.mny`) files.

Jackcess itself deliberately ships without this functionality, as the encryption schemes used by Access and Money rely on cryptographic primitives that are more sensibly maintained in a separate module with its own dependency on [Bouncy Castle](https://www.bouncycastle.org/). This project supplies that missing piece as a `CodecProvider` that plugs directly into Jackcess.

Jackcess Encrypt is not an application. There is no GUI. It's a library, intended for other developers to build Java applications on top of Jackcess.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/list-check-dark.svg"><img src=".github/icons/list-check.svg" height="20" alt=""></picture> Key Features

* **Drop-in Codec**: Implements Jackcess's `CodecProvider` SPI. Plug it into `DatabaseBuilder` and encrypted files just open.

* **Broad Format Coverage**: Supports classic Jet/MSISAM RC4 obfuscation, the RC4 CryptoAPI and binary document RC4 schemes, as well as modern Office/ECMA-376 standard and agile encryption (AES) used by `.accdb`. Extensible ("external provider") encryption is not supported, as it relies on arbitrary third-party providers.

* **Microsoft Money Support**: Reads password-protected and unprotected Money (`.mny`) files.

* **Flexible Password Retrieval**: Provide a password directly, or supply it lazily via a `Supplier<String>` / `PasswordCallback`, invoked only if the file actually requires one.

<p style="height: 20px;">&nbsp;</p>

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/stack-2-dark.svg"><img src=".github/icons/stack-2.svg" height="20" alt=""></picture> Tech Stack & Dependencies

* **Java Version**: 8 or higher at runtime. As of 5.2.0 Jackcess Encrypt runs on Java 8 again (versions 5.1.0 to 5.1.6 required Java 11), together with Jackcess 5.2.0 or later. LTS versions like Java 17 and 21 are fully supported and tested. Building the project itself requires JDK 21 or higher.

* **Main Dependencies**:
  * [Jackcess](https://github.com/spannm/jackcess) (the base library this project extends)
  * [Bouncy Castle](https://www.bouncycastle.org/) (`bcprov-jdk18on`, for the underlying cryptographic primitives)

* **Build Tool**: [Maven](https://maven.apache.org/)

* **Code Quality**: Enforced via Checkstyle and PMD.

<p style="height: 20px;">&nbsp;</p>

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/package-dark.svg"><img src=".github/icons/package.svg" height="20" alt=""></picture> Installation

Add Jackcess Encrypt alongside Jackcess itself.

### Maven (`pom.xml`)

```xml
<dependency>
    <groupId>io.github.spannm</groupId>
    <artifactId>jackcess</artifactId>
    <version>5.3.0</version>
</dependency>
<dependency>
    <groupId>io.github.spannm</groupId>
    <artifactId>jackcess-encrypt</artifactId>
    <version>5.3.0</version>
</dependency>
```

### Gradle (Groovy / `build.gradle`)

```groovy
implementation 'io.github.spannm:jackcess:5.3.0'
implementation 'io.github.spannm:jackcess-encrypt:5.3.0'
```

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/rocket-dark.svg"><img src=".github/icons/rocket.svg" height="20" alt=""></picture> Usage Example

Register a `CryptCodecProvider` on the `DatabaseBuilder` before opening an encrypted database:

```java
import io.github.spannm.jackcess.*;
import io.github.spannm.jackcess.encrypt.CryptCodecProvider;

import java.io.File;

try (Database db = new DatabaseBuilder()
        .withFile(new File("encrypted.accdb"))
        .withCodecProvider(new CryptCodecProvider("myPassword"))
        .open()) {

    Table table = db.getTable("friends");
    for (Row row : table) {
        System.out.println("Friend Name: " + row.get("name"));
    }
}
```

Not every "encrypted" Access file actually requires a password. Many older formats merely obfuscate the data with a key stored in the file itself. In that case `CryptCodecProvider` works without any password at all.

## <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/heart-dark.svg"><img src=".github/icons/heart.svg" height="20" alt=""></picture> Origin & Maintenance

This project was forked from the original [Jackcess Encrypt project on SourceForge](https://sourceforge.net/projects/jackcessencrypt/), and is maintained as a companion to [Jackcess](https://github.com/spannm/jackcess). The two projects are released together, although their version numbers are independent.

### <picture><source media="(prefers-color-scheme: dark)" srcset=".github/icons/scale-dark.svg"><img src=".github/icons/scale.svg" height="20" alt=""></picture> License

Jackcess Encrypt is licensed under the **Apache License, Version 2.0**. See [LICENSE.txt](LICENSE.txt) for details.

<p style="height: 40px;">&nbsp;</p>

<div align="center">
<table style="border-collapse: collapse;">
  <tr>
    <td align="center" style="padding: 40px; border: 2px solid #3a82c2;">
      <picture><img src=".github/icons/star.svg" height="20" alt=""></picture> <picture><img src=".github/icons/star.svg" height="28" alt=""></picture> <picture><img src=".github/icons/star.svg" height="20" alt=""></picture><br><br>
      <strong>Enjoying Jackcess Encrypt? Please <a href="https://github.com/spannm/jackcess-encrypt">leave a star</a> to support the project!</strong><br>
      <small>Your stars help others discover the project and keep it maintained.</small>
    </td>
  </tr>
</table>
</div>
