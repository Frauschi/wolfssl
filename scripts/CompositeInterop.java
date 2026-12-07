/* CompositeInterop.java
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

/* Bouncy Castle side of scripts/composite-interop.c, same row layout.
 *
 *   java CompositeInterop gen <dir>    write all 16 rows
 *   java CompositeInterop check <dir>  verify a peer's rows, sign with each
 *                                      private key into bc_sig*.bin, and
 *                                      verify any wolf_sig*.bin
 */

import java.io.File;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.spec.ContextParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;

public class CompositeInterop {
    static final String BC = "BC";
    static final String[] ROWS = {
        "MLDSA44-RSA2048-PSS-SHA256", "MLDSA44-RSA2048-PKCS15-SHA256",
        "MLDSA44-Ed25519-SHA512", "MLDSA44-ECDSA-P256-SHA256",
        "MLDSA65-RSA3072-PSS-SHA512", "MLDSA65-RSA3072-PKCS15-SHA512",
        "MLDSA65-RSA4096-PSS-SHA512", "MLDSA65-RSA4096-PKCS15-SHA512",
        "MLDSA65-ECDSA-P256-SHA512", "MLDSA65-ECDSA-P384-SHA512",
        "MLDSA65-Ed25519-SHA512", "MLDSA87-ECDSA-P384-SHA512",
        "MLDSA87-Ed448-SHAKE256", "MLDSA87-RSA3072-PSS-SHA512",
        "MLDSA87-RSA4096-PSS-SHA512", "MLDSA87-ECDSA-P521-SHA512" };
    static final byte[] MSG = "The quick brown fox jumps over the lazy dog."
        .getBytes(StandardCharsets.US_ASCII);
    static final byte[] CTX = "interop-ctx".getBytes(StandardCharsets.US_ASCII);
    static final long DAY = 86400000L;

    interface Check {
        boolean run() throws Exception;
    }

    static int fails = 0;

    static Signature sig(String alg, byte[] ctx) throws Exception {
        Signature s = Signature.getInstance(alg, BC);
        if (ctx != null) {
            s.setParameter(new ContextParameterSpec(ctx));
        }
        return s;
    }

    static byte[] sign(String alg, PrivateKey k, byte[] ctx) throws Exception {
        Signature s = sig(alg, ctx);
        s.initSign(k);
        s.update(MSG);
        return s.sign();
    }

    static boolean verify(String alg, PublicKey k, byte[] ctx, Path p)
            throws Exception {
        Signature s = sig(alg, ctx);
        s.initVerify(k);
        s.update(MSG);
        return s.verify(Files.readAllBytes(p));
    }

    /* "ok", "FAIL(...)", or "none" for a missing optional file. */
    static String result(Check c, boolean optional) {
        String r;
        try {
            r = c.run() ? "ok" : "FAIL";
        }
        catch (NoSuchFileException e) {
            r = optional ? "none" : "FAIL(missing " + e.getMessage() + ")";
        }
        catch (Exception e) {
            r = "FAIL(" + e.getClass().getSimpleName() + ": " +
                e.getMessage() + ")";
        }
        if (r.startsWith("FAIL")) {
            fails++;
        }
        return r;
    }

    static void gen(Path base) throws Exception {
        Date nb = new Date(System.currentTimeMillis() - DAY);
        Date na = new Date(System.currentTimeMillis() + 3650L * DAY);
        JcaX509ExtensionUtils eu = new JcaX509ExtensionUtils();
        for (String alg : ROWS) {
            Path d = base.resolve(alg);
            Files.createDirectories(d);
            KeyPair kp = KeyPairGenerator.getInstance(alg, BC)
                .generateKeyPair();
            ContentSigner cs = new JcaContentSignerBuilder(alg)
                .setProvider(BC).build(kp.getPrivate());
            X500Name n = new X500Name("CN=" + alg + ",O=BC interop");
            int ku = KeyUsage.digitalSignature | KeyUsage.keyCertSign |
                KeyUsage.cRLSign;
            byte[] cert = new JcaX509v3CertificateBuilder(n,
                new BigInteger(63, new SecureRandom()).add(BigInteger.ONE),
                nb, na, n, kp.getPublic())
                .addExtension(Extension.basicConstraints, true,
                    new BasicConstraints(true))
                .addExtension(Extension.keyUsage, true, new KeyUsage(ku))
                .addExtension(Extension.subjectKeyIdentifier, false,
                    eu.createSubjectKeyIdentifier(kp.getPublic()))
                .build(cs).getEncoded();
            byte[] csr = new JcaPKCS10CertificationRequestBuilder(
                new X500Name("CN=" + alg + " csr"), kp.getPublic())
                .build(cs).getEncoded();
            X509v2CRLBuilder crl = new X509v2CRLBuilder(n, nb);
            crl.setNextUpdate(na);
            crl.addCRLEntry(BigInteger.valueOf(4242), nb,
                CRLReason.keyCompromise);
            Files.write(d.resolve("priv.der"), kp.getPrivate().getEncoded());
            Files.write(d.resolve("pub.der"), kp.getPublic().getEncoded());
            Files.write(d.resolve("cert.der"), cert);
            Files.write(d.resolve("csr.der"), csr);
            Files.write(d.resolve("crl.der"), crl.build(cs).getEncoded());
            Files.write(d.resolve("msg.bin"), MSG);
            Files.write(d.resolve("sig.bin"),
                sign(alg, kp.getPrivate(), null));
            Files.write(d.resolve("sig_ctx.bin"),
                sign(alg, kp.getPrivate(), CTX));
            System.out.println("gen," + alg + ",ok");
        }
    }

    static void checkRow(CertificateFactory cf, Path d) throws Exception {
        X509Certificate c;
        try (InputStream in = Files.newInputStream(d.resolve("cert.der"))) {
            c = (X509Certificate)cf.generateCertificate(in);
        }
        String alg = c.getSigAlgName();
        PublicKey pub = c.getPublicKey();
        KeyFactory kf = KeyFactory.getInstance(alg, BC);
        StringBuilder sb = new StringBuilder("check," + d.getFileName());

        sb.append(",cert=").append(result(() -> {
            c.verify(pub, BC);
            c.checkValidity();
            return alg.equals(d.getFileName().toString());
        }, false));
        sb.append(",csr=").append(result(() ->
            new PKCS10CertificationRequest(Files.readAllBytes(
                d.resolve("csr.der"))).isSignatureValid(
                new JcaContentVerifierProviderBuilder().setProvider(BC)
                    .build(pub)), false));
        sb.append(",crl=").append(result(() -> {
            X509CRL crl;
            try (InputStream in = Files.newInputStream(
                    d.resolve("crl.der"))) {
                crl = (X509CRL)cf.generateCRL(in);
            }
            crl.verify(pub, BC);
            return crl.getIssuerX500Principal().equals(
                c.getSubjectX500Principal());
        }, false));
        sb.append(",pub=").append(result(() -> Arrays.equals(
            kf.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(
                d.resolve("pub.der")))).getEncoded(), pub.getEncoded()),
            false));
        sb.append(",priv=").append(result(() -> {
            PrivateKey k = kf.generatePrivate(new PKCS8EncodedKeySpec(
                Files.readAllBytes(d.resolve("priv.der"))));
            Files.write(d.resolve("bc_sig.bin"), sign(alg, k, null));
            Files.write(d.resolve("bc_sig_ctx.bin"), sign(alg, k, CTX));
            return verify(alg, pub, null, d.resolve("bc_sig.bin"));
        }, false));
        for (String s : new String[] { "sig", "sig_ctx", "wolf_sig",
                "wolf_sig_ctx" }) {
            byte[] ctx = s.endsWith("ctx") ? CTX : null;
            sb.append(",").append(s).append("=").append(result(() ->
                verify(alg, pub, ctx, d.resolve(s + ".bin")),
                s.startsWith("wolf_")));
        }
        System.out.println(sb.append(",certSz=")
            .append(c.getEncoded().length));
    }

    static void check(Path base) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509", BC);
        File[] dirs = base.toFile().listFiles(File::isDirectory);
        if (dirs == null || dirs.length == 0) {
            throw new Exception("no rows in " + base);
        }
        Arrays.sort(dirs);
        for (File f : dirs) {
            try {
                checkRow(cf, f.toPath());
            }
            catch (Exception e) {
                fails++;
                System.out.println("check," + f.getName() + ",FAIL(" + e + ")");
            }
        }
        System.out.println(fails + " checks failed in " + dirs.length +
            " rows");
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 2 ||
                !(args[0].equals("gen") || args[0].equals("check"))) {
            System.out.println("usage: CompositeInterop gen|check <dir>");
            System.exit(2);
        }
        Security.addProvider(new BouncyCastleProvider());
        if (args[0].equals("gen")) {
            gen(Paths.get(args[1]));
        }
        else {
            check(Paths.get(args[1]));
        }
        System.exit(fails == 0 ? 0 : 1);
    }
}
