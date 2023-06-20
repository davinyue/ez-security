package org.rdlinux.ezsecurity;

import org.junit.Test;
import org.rdlinux.ezsecurity.shiro.security.client.impl.encryptionjwt.EncryptionJwtProfileCreator;
import org.rdlinux.ezsecurity.shiro.security.client.impl.encryptionjwt.EncryptionJwtTokenGenerator;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.RSAUtils;
import org.rdlinux.luava.json.JacksonUtils;

public class TokenTest {
    @Test
    public void test() {
        RSAUtils.StringKeyPair stringKeyPair = RSAUtils.genStringKeyPair(512);
        System.out.println("公钥:" + stringKeyPair.getPublicKey());
        System.out.println("私钥:" + stringKeyPair.getPrivateKey());
        EncryptionJwtTokenGenerator generator = new EncryptionJwtTokenGenerator(stringKeyPair.getPrivateKey());
        SubjectProfile subjectProfile = new SubjectProfile("jwt");
        subjectProfile.setId("1234");
        subjectProfile.getAttributes().put("name", "张三");
        String token = generator.generate(7000, subjectProfile);
        System.out.println(token);
        System.out.println("token长度:" + token.length());
        EncryptionJwtProfileCreator authenticator = new EncryptionJwtProfileCreator(stringKeyPair.getPublicKey());
        System.out.println(JacksonUtils.toJsonString(authenticator.validate(token)));
    }

    @Test
    public void test1() {
        RSAUtils.StringKeyPair stringKeyPair = new RSAUtils.StringKeyPair(
                "MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEAhdZjvDk41/p+lVjDSNJMIPCzM+ZdqkxTvmMX/ZJ1Hu5BBSQoSZqNd6BwJ7DvQCl46X332pvHgmbycJDfq/cdTwIDAQABAkAPP7UPXgmu+fhwNbPSWTuZSTNxx16Gp7mm6I10M7qqclpgsNKoglvk904pJkQbCmCt8UjRCg228KskJ9BQscdhAiEA07Dl4Y5JgiFA0yKJ9MynttWNGp4f/3+F3gNLnGYa7D8CIQCh2deDvwTITPkH3kssdhiMr7q83GOwHYoHisGp+IvK8QIhAK84Ty8hvUqPB787aYFNHM1DeeY8WDP9c+rOQ3mTMlm1AiAzHlWWM8+z37PLy2bczRPl417MZaNKrZm51hZis7CbUQIgCNgNmTofaS8GaeL66GHWMubwBkillDMbjUuODSmDr6k=",
                "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAIXWY7w5ONf6fpVYw0jSTCDwszPmXapMU75jF/2SdR7uQQUkKEmajXegcCew70ApeOl999qbx4Jm8nCQ36v3HU8CAwEAAQ=="
        );
        System.out.println("公钥:" + stringKeyPair.getPublicKey());
        System.out.println("私钥:" + stringKeyPair.getPrivateKey());
        EncryptionJwtTokenGenerator generator = new EncryptionJwtTokenGenerator(stringKeyPair.getPrivateKey());
        SubjectProfile subjectProfile = new SubjectProfile("jwt");
        subjectProfile.setId("1234");
        subjectProfile.getAttributes().put("name", "张三");
        String token = generator.generate(7000, subjectProfile);
        System.out.println(token);
        System.out.println("token长度:" + token.length());
        EncryptionJwtProfileCreator authenticator = new EncryptionJwtProfileCreator(stringKeyPair.getPublicKey());
        System.out.println(JacksonUtils.toJsonString(authenticator.validate(token)));
    }
}
