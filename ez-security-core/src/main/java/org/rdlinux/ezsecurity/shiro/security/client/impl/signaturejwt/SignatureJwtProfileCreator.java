package org.rdlinux.ezsecurity.shiro.security.client.impl.signaturejwt;

import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.ezsecurity.shiro.security.credentials.Credentials;
import org.rdlinux.ezsecurity.shiro.security.profile.ProfileCreator;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.shiro.utils.Ed25519Utils;
import org.rdlinux.ezsecurity.shiro.utils.UrlBase64Utils;
import org.rdlinux.ezsecurity.utils.Assert;
import org.rdlinux.luava.json.JacksonUtils;

public class SignatureJwtProfileCreator implements ProfileCreator {
    /**
     * 公钥
     */
    private String publicKey;
    /**
     * 公钥持有器
     */
    private PublicKeyHolder publicKeyHolder;

    public SignatureJwtProfileCreator(String publicKey) {
        Assert.notEmpty(publicKey, "publicKey can not be empty");
        this.publicKey = publicKey;
    }

    public SignatureJwtProfileCreator(PublicKeyHolder publicKeyHolder) {
        Assert.notNull(publicKeyHolder, "publicKeyHolder can not be null");
        this.publicKeyHolder = publicKeyHolder;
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
        String token = credentials.get();
        String[] jwt = token.split(SignatureJwtTokenGenerator.SPLIT_REGEX);
        ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
        // 无效格式
        if (jwt.length != 2) {
            throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                    errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
        }
        String payload = UrlBase64Utils.decodeToString(jwt[0]);
        boolean isVerify;
        try {
            isVerify = Ed25519Utils.verifySignature(this.getPublicKey(), jwt[1], jwt[0]);
        } catch (Exception e) {
            throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                    errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
        }
        if (!isVerify) {
            throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                    errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
        }
        profile = JacksonUtils.conversion(payload, SubjectProfile.class);
        long expiration = Long.parseLong(profile.getAttributes().get(SignatureJwtTokenGenerator.EXPIRATION_KEY)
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
