package org.rdlinux.ezsecurity.oauth2.profile.extractor.impl;

import org.rdlinux.ezsecurity.oauth2.exception.OAuthException;
import org.rdlinux.ezsecurity.oauth2.profile.impl.WeChatOauthResource;
import org.rdlinux.luava.json.JacksonUtils;

public class WeChatOAuth2ProfileExtractor extends DefaultOAuth2ProfileExtractor {
    @Override
    protected WeChatOauthResource applicationJsonExtract(String body) {
        WeChatOauthResource weChatProfile = JacksonUtils.conversion(body, WeChatOauthResource.class);
        if (weChatProfile.getErrcode() != null && weChatProfile.getErrcode() != 0) {
            throw new OAuthException(weChatProfile.getErrmsg());
        }
        return weChatProfile;
    }
}
