package org.rdlinux.ezsecurity.shiro.security.client.impl.ezoauth2;

import com.fasterxml.jackson.core.type.TypeReference;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.Ret;
import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.accesstoken.extractor.impl.DefaultOAuth2AccessTokenExtractor;
import org.rdlinux.luava.json.JacksonUtils;

public class EzOAuth2AccessTokenExtractor extends DefaultOAuth2AccessTokenExtractor {
    @Override
    public OAuth2AccessToken applicationJsonExtract(String body) {
        Ret<OAuth2AccessToken> ret = JacksonUtils.conversion(body,
                new TypeReference<Ret<OAuth2AccessToken>>() {
                });
        if (ret.getCode() != 0) {
            throw new ErrorCodeException(ret.getCode(), ret.getMsg());
        }
        return ret.getData();
    }
}
