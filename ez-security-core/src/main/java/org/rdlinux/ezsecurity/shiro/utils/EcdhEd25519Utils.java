package org.rdlinux.ezsecurity.shiro.utils;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.UrlBase64;
import org.rdlinux.ezsecurity.StringKeyPair;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

public class EcdhEd25519Utils {
    private static final String ALGORITHM = "Ed25519";
    private static final String PROVIDER = "BC";

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * 随机生成密钥对
     */
    public static StringKeyPair genStringKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance(ALGORITHM, PROVIDER);
            KeyPair kp = kpg.generateKeyPair();
            PrivateKey privateKey = kp.getPrivate();
            PublicKey publicKey = kp.getPublic();
            // 1. 公钥编码为 Base64 字符串
            String publicKeyBase64 = Base64.toBase64String(publicKey.getEncoded());
            // 2. 私钥编码为 Base64 字符串（只用于存储在服务端，不建议泄露）
            String privateKeyBase64 = Base64.toBase64String(privateKey.getEncoded());
            return new StringKeyPair(privateKeyBase64, publicKeyBase64);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static String signature(String privateKeyBase64, String date) {
        try {
            byte[] privateBytes = Base64.decode(privateKeyBase64);
            // 1. 构造 PKCS8EncodedKeySpec
            PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateBytes);
            // 2. 获取 EC 算法的密钥工厂
            KeyFactory kf = KeyFactory.getInstance(ALGORITHM);
            // 3. 生成 PrivateKey 对象
            PrivateKey privateKey = kf.generatePrivate(keySpec);
            Signature ecdsa = Signature.getInstance(ALGORITHM, PROVIDER);
            ecdsa.initSign(privateKey);
            ecdsa.update(date.getBytes(StandardCharsets.UTF_8));
            byte[] signature = ecdsa.sign();
            return new String(UrlBase64.encode(signature), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static boolean verifySignature(String publicKeyBase64, String signature, String data) {
        try {
            byte[] pubKeyBytes = Base64.decode(publicKeyBase64);
            // 2. 构造密钥规范
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(pubKeyBytes);
            // 3. 生成 PublicKey 对象
            KeyFactory keyFactory = KeyFactory.getInstance(ALGORITHM);
            PublicKey publicKey = keyFactory.generatePublic(keySpec);
            // 4. 验签
            Signature sign = Signature.getInstance(ALGORITHM, PROVIDER);
            sign.initVerify(publicKey);
            sign.update(data.getBytes(StandardCharsets.UTF_8));
            return sign.verify(UrlBase64.decode(signature));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
