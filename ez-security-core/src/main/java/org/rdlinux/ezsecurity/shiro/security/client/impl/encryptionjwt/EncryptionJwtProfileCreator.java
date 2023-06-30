package org.rdlinux.ezsecurity.shiro.security.client.impl.encryptionjwt;

import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.ezsecurity.shiro.security.credentials.Credentials;
import org.rdlinux.ezsecurity.shiro.security.profile.ProfileCreator;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.AESUtils;
import org.rdlinux.ezsecurity.shiro.utils.RSAUtils;
import org.rdlinux.ezsecurity.utils.Assert;
import org.rdlinux.luava.json.JacksonUtils;

import java.net.URLDecoder;

public class EncryptionJwtProfileCreator implements ProfileCreator {
    /**
     * 公钥
     */
    private String publicKey;
    /**
     * 公钥持有器
     */
    private PublicKeyHolder publicKeyHolder;

    public EncryptionJwtProfileCreator(String publicKey) {
        Assert.notEmpty(publicKey, "publicKey can not be empty");
        this.publicKey = publicKey;
    }

    public EncryptionJwtProfileCreator(PublicKeyHolder publicKeyHolder) {
        Assert.notNull(publicKeyHolder, "publicKeyHolder can not be null");
        this.publicKeyHolder = publicKeyHolder;
    }

    public static String decodeToken(String token) {
        try {
            while (token.contains("%")) {
                token = URLDecoder.decode(token, "UTF-8");
            }
        } catch (Exception ignored) {
        }
        return token;
    }

    private String getPublicKey() {
        if (this.publicKeyHolder != null) {
            return this.publicKeyHolder.getPublicKey();
        } else {
            return this.publicKey;
        }
    }

    public SubjectProfile validate(String token) {
        Credentials tokenCredentials = new Credentials(token);
        return this.create(tokenCredentials);
    }

    @Override
    public SubjectProfile create(Credentials credentials) {
        if (credentials == null || credentials.getCredentialsValue() == null) {
            return null;
        }
        SubjectProfile profile;
        String token = EncryptionJwtProfileCreator.decodeToken(credentials.get());
        String[] jwt = token.split(EncryptionJwtTokenGenerator.SPLIT_STR);
        ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
        // 无效格式
        if (jwt.length != 2) {
            throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                    errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
        }
        String payload;
        try {
            String key = RSAUtils.decryptByPublicKey(jwt[0], this.getPublicKey());
            payload = AESUtils.decrypt(jwt[1], key);
        } catch (Exception e) {
            throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                    errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
        }
        profile = JacksonUtils.conversion(payload, SubjectProfile.class);
        long expiration = Long.parseLong(profile.getAttributes().get(EncryptionJwtTokenGenerator.EXPIRATION_KEY)
                .toString());
        // 过期
        if ((expiration * 1000) < System.currentTimeMillis()) {
            throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                    errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
        }
        profile.getAttributes().put(AuthConstant.TOKEN_KEY, credentials.get());
        return profile;
    }

    @FunctionalInterface
    public interface PublicKeyHolder {
        String getPublicKey();
    }
}
