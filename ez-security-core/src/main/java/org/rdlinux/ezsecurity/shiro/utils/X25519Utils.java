package org.rdlinux.ezsecurity.shiro.utils;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Base64;
import org.rdlinux.ezsecurity.StringKeyPair;

import javax.crypto.KeyAgreement;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * X25519密钥交换加解密工具
 */
public class X25519Utils {
    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * 随机生成密钥对
     */
    public static StringKeyPair genStringKeyPair() {
        try {
            // 1. 接收方生成密钥对（私钥保留，公钥分发）
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("X25519", "BC");
            // 注意：X25519 没有真正意义的 keySize，这里传 255 或忽略都可
            keyPairGenerator.initialize(255, new SecureRandom());
            KeyPair receiverKeyPair = keyPairGenerator.generateKeyPair();
            // 1. 公钥编码为 Base64 字符串
            PublicKey publicKey = receiverKeyPair.getPublic();
            String publicKeyBase64 = Base64.toBase64String(publicKey.getEncoded());
            // 2. 私钥编码为 Base64 字符串（只用于存储在服务端，不建议泄露）
            PrivateKey privateKey = receiverKeyPair.getPrivate();
            String privateKeyBase64 = Base64.toBase64String(privateKey.getEncoded());
            return new StringKeyPair(privateKeyBase64, publicKeyBase64);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * 获取共享密钥
     */
    private static byte[] getSharedSecret(String publicKeyBase64, String privateKeyBase64) {
        try {
            // 1. 恢复私钥
            byte[] privateByte = Base64.decode(publicKeyBase64);
            KeyFactory keyFactory = KeyFactory.getInstance("X25519", "BC");
            PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privateByte));

            // 2. 恢复对方公钥
            byte[] pubBytes = Base64.decode(privateKeyBase64);
            PublicKey peerPublicKey = keyFactory.generatePublic(new X509EncodedKeySpec(pubBytes));
            // 3. 执行 X25519 密钥协商
            KeyAgreement agreement = KeyAgreement.getInstance("X25519", "BC");
            agreement.init(privateKey);
            agreement.doPhase(peerPublicKey, true);
            return agreement.generateSecret();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * 加密
     */
    public static String encrypt(String serverPrivateKey, String clientPublicKey, String data) {
        try {
            byte[] sharedSecret = getSharedSecret(serverPrivateKey, clientPublicKey);
            // 取前32字节做 AES-256 key
            byte[] aesKey = Arrays.copyOf(sharedSecret, 16);
            //使用aes解密
            return AESUtils.encrypt(data, aesKey);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * 加密
     */
    public static String decrypt(String clientPrivateKey, String serverPublicKey, String data) {
        try {
            byte[] sharedSecret = getSharedSecret(clientPrivateKey, serverPublicKey);
            // 取前32字节做 AES-256 key
            byte[] aesKey = Arrays.copyOf(sharedSecret, 16);
            //使用aes解密
            return AESUtils.decrypt(data, aesKey);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
