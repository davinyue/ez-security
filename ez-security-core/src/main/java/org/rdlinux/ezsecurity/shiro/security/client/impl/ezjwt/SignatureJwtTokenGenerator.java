package org.rdlinux.ezsecurity.shiro.security.client.impl.ezjwt;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.PropertyAccessor;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.rdlinux.ezsecurity.shiro.security.client.TokenGenerator;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.Ed25519Utils;
import org.rdlinux.ezsecurity.shiro.utils.UrlBase64Utils;

import java.util.concurrent.ThreadLocalRandom;

public class SignatureJwtTokenGenerator implements TokenGenerator {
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
     * 令牌唯一标识声明键，用于避免确定性签名算法在同一秒内生成重复令牌。
     */
    public static final String TOKEN_ID_CLAIM = "jti";
    /**
     * 对象序列化器
     */
    private final ObjectMapper objectMapper;
    /**
     * 私钥
     */
    private final String privateKey;

    public SignatureJwtTokenGenerator(String privateKey) {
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
        profile.getAttributes().put(EXPIRATION_KEY, System.currentTimeMillis() / 1000 + expiresIn);
        // 加一个最长 7 位的随机值（例如 "1z141z3"），单用户同秒内碰撞概率可忽略
        profile.getAttributes().put(TOKEN_ID_CLAIM, Integer.toUnsignedString(ThreadLocalRandom.current().nextInt(),
                36));
        String payload;
        try {
            payload = this.objectMapper.writeValueAsString(profile);
        } catch (JsonProcessingException e) {
            throw new RuntimeException(e);
        }
        payload = UrlBase64Utils.encode(payload);
        return payload + SPLIT_STR + Ed25519Utils.signature(this.privateKey, payload);
    }
}
