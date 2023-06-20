package org.rdlinux.ezsecurity.oauth2.profile.extractor.impl;

import org.rdlinux.ezsecurity.oauth2.exception.OAuthException;
import org.rdlinux.ezsecurity.oauth2.profile.impl.WeChatMiniProgramOauthResource;
import org.rdlinux.luava.json.JacksonUtils;

public class WeChatMpOAuth2ProfileExtractor extends DefaultOAuth2ProfileExtractor {
    @Override
    protected WeChatMiniProgramOauthResource applicationJsonExtract(String body) {
        WeChatMiniProgramOauthResource profile = JacksonUtils.conversion(body, WeChatMiniProgramOauthResource.class);
        if (profile.getErrcode() != null && profile.getErrcode() != 0) {
            throw new OAuthException(profile.getErrmsg());
        }
        return profile;
    }
}
