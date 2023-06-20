package org.rdlinux.ezsecurity.oauth2.profile.extractor.impl;

import org.rdlinux.ezsecurity.oauth2.exception.OAuthException;
import org.rdlinux.ezsecurity.oauth2.profile.impl.DefaultOauthResource;
import org.rdlinux.ezsecurity.oauth2.profile.impl.QQOauthResource;


public class QQOAuth2ProfileExtractor extends DefaultOAuth2ProfileExtractor {
    @Override
    protected QQOauthResource applicationJsonExtract(String body) {
        body = body.substring(body.indexOf("{"), body.indexOf("}") + 1);
        DefaultOauthResource defaultProfile = super.applicationJsonExtract(body);
        Object error = defaultProfile.getAttributes().get("error");
        if (error != null && !"0".equals(error.toString())) {
            throw new OAuthException((String) defaultProfile.getAttributes().get("error_description"));
        }
        QQOauthResource profile = new QQOauthResource();
        profile.setOpenId((String) defaultProfile.getAttributes().get("openid"));
        profile.setAttributes(defaultProfile.getAttributes());
        return profile;
    }
}
