package org.rdlinux.ezsecurity;

import org.junit.jupiter.api.Test;
import org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt.EncryptionJwtProfileCreator;
import org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt.EncryptionJwtTokenGenerator;
import org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt.SignatureJwtProfileCreator;
import org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt.SignatureJwtTokenGenerator;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.Ed25519Utils;
import org.rdlinux.ezsecurity.shiro.utils.RSAUtils;
import org.rdlinux.luava.json.JacksonUtils;

public class TokenTest {
    @Test
    public void rsaAesTest() {
        StringKeyPair stringKeyPair = RSAUtils.genStringKeyPair(4094);
        System.out.println("公钥:" + stringKeyPair.getPublicKey());
        System.out.println("私钥:" + stringKeyPair.getPrivateKey());
        EncryptionJwtTokenGenerator generator = new EncryptionJwtTokenGenerator(stringKeyPair.getPrivateKey());
        SubjectProfile subjectProfile = new SubjectProfile("1234", "jwt");
        subjectProfile.getAttributes().put("name", "张三");
        String token = generator.generate(7000, subjectProfile);
        System.out.println("token: " + token);
        System.out.println("token长度: " + token.length());
        EncryptionJwtProfileCreator authenticator = new EncryptionJwtProfileCreator(stringKeyPair.getPublicKey());
        System.out.println(JacksonUtils.toJsonString(authenticator.validate(token)));
    }

    @Test
    public void ed25519Test() {
        StringKeyPair stringKeyPair = Ed25519Utils.genStringKeyPair();
        System.out.println("公钥:" + stringKeyPair.getPublicKey());
        System.out.println("私钥:" + stringKeyPair.getPrivateKey());
        SignatureJwtTokenGenerator generator = new SignatureJwtTokenGenerator(stringKeyPair.getPrivateKey());
        SubjectProfile subjectProfile = new SubjectProfile("1234", "signJwt");
        subjectProfile.getAttributes().put("name", "张三");
        String token = generator.generate(7000, subjectProfile);
        System.out.println("token:" + token);
        System.out.println("token长度:" + token.length());
        SignatureJwtProfileCreator authenticator = new SignatureJwtProfileCreator(stringKeyPair.getPublicKey());
        System.out.println(JacksonUtils.toJsonString(authenticator.validate(token)));
    }
}
