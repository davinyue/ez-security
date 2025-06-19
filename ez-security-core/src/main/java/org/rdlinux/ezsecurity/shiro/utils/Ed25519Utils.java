package org.rdlinux.ezsecurity.shiro.utils;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Base64;
import org.bouncycastle.util.encoders.UrlBase64;
import org.rdlinux.ezsecurity.StringKeyPair;
import org.rdlinux.ezsecurity.utils.Assert;

import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * Ed25519非对称椭圆曲线签名(ECC)
 */
public class Ed25519Utils {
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

    /**
     * 签名
     *
     * @param privateKeyBase64 使用base64编码的私钥
     * @param data             原始数据
     * @return 返回使用urlBase64编码的签名值
     */
    public static String signature(String privateKeyBase64, String data) {
        Assert.notEmpty(privateKeyBase64, "privateKeyBase64 must not be null");
        Assert.notEmpty(data, "data must not be null");
        try {
            byte[] privateBytes = Base64.decode(privateKeyBase64);
            // 1. 构造 PKCS8EncodedKeySpec
            PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateBytes);
            // 2. 获取算法的密钥工厂
            KeyFactory kf = KeyFactory.getInstance(ALGORITHM);
            // 3. 生成 PrivateKey 对象
            PrivateKey privateKey = kf.generatePrivate(keySpec);
            Signature signer = Signature.getInstance(ALGORITHM, PROVIDER);
            signer.initSign(privateKey);
            signer.update(data.getBytes(StandardCharsets.UTF_8));
            byte[] signature = signer.sign();
            return new String(UrlBase64.encode(signature), StandardCharsets.UTF_8).replace(".", "");
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * 验签
     *
     * @param publicKeyBase64 使用base64编码的公钥
     * @param signature       使用urlBase64编码的签名值
     * @param data            原始数据
     * @return 返回签名值是否有效
     */
    public static boolean verifySignature(String publicKeyBase64, String signature, String data) {
        Assert.notEmpty(publicKeyBase64, "publicKeyBase64 must not be null");
        Assert.notEmpty(signature, "signature must not be null");
        Assert.notEmpty(data, "data must not be null");
        StringBuilder signatureBuilder = new StringBuilder(signature);
        while (signatureBuilder.length() % 4 != 0) {
            signatureBuilder.append('.');
        }
        try {
            byte[] pubKeyBytes = Base64.decode(publicKeyBase64);
            //构造密钥规范
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(pubKeyBytes);
            //生成 PublicKey 对象
            KeyFactory keyFactory = KeyFactory.getInstance(ALGORITHM);
            PublicKey publicKey = keyFactory.generatePublic(keySpec);
            //验签
            Signature signer = Signature.getInstance(ALGORITHM, PROVIDER);
            signer.initVerify(publicKey);
            signer.update(data.getBytes(StandardCharsets.UTF_8));
            return signer.verify(UrlBase64.decode(signatureBuilder.toString()));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
