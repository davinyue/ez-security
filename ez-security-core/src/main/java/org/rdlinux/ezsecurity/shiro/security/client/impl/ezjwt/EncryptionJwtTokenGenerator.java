package org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.PropertyAccessor;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.rdlinux.ezsecurity.shiro.security.client.TokenGenerator;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.AESUtils;
import org.rdlinux.ezsecurity.shiro.utils.RSAUtils;

import java.util.UUID;

public class EncryptionJwtTokenGenerator implements TokenGenerator {
    /**
     * 分隔符
     */
    public static final String SPLIT_STR = ".";
    /**
     * 分隔符正则
     */
    public static final String SPLIT_REGEX = "\\.";
    /**
     * 过期key
     */
    public static final String EXPIRATION_KEY = "exp";
    /**
     * 对象序列化器
     */
    private final ObjectMapper objectMapper;
    /**
     * 私钥
     */
    private final String privateKey;

    public EncryptionJwtTokenGenerator(String privateKey) {
        ObjectMapper objectMapper = new ObjectMapper();
        objectMapper.setVisibility(PropertyAccessor.SETTER, JsonAutoDetect.Visibility.NONE);
        objectMapper.setVisibility(PropertyAccessor.GETTER, JsonAutoDetect.Visibility.NONE);
        objectMapper.setVisibility(PropertyAccessor.FIELD, JsonAutoDetect.Visibility.ANY);
        objectMapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
        objectMapper.setSerializationInclusion(JsonInclude.Include.NON_NULL);
        this.objectMapper = objectMapper;
        this.privateKey = privateKey;
    }

    /**
     * 生成token
     *
     * @param expiresIn 有效期, 单位秒
     * @param profile   配置
     */
    @Override
    public String generate(long expiresIn, SubjectProfile profile) {
        String rand = UUID.randomUUID().toString().replace("-", "").substring(8, 24);
        String header = RSAUtils.encryptByPrivateKey(rand, this.privateKey);
        header = header.replace(".", "");
        profile.getAttributes().put(EXPIRATION_KEY, System.currentTimeMillis() / 1000 + expiresIn);
        String payload;
        try {
            payload = this.objectMapper.writeValueAsString(profile);
        } catch (JsonProcessingException e) {
            throw new RuntimeException(e);
        }
        payload = AESUtils.encrypt(payload, rand.getBytes());
        return header + SPLIT_STR + payload;
    }
}
