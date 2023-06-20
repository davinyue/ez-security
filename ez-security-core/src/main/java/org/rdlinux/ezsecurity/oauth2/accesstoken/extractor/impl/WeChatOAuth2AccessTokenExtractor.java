package org.rdlinux.ezsecurity.oauth2.accesstoken.extractor.impl;

import org.apache.http.HttpResponse;
import org.rdlinux.ezsecurity.oauth2.accesstoken.WeChatOAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.exception.OAuthException;
import org.rdlinux.luava.json.JacksonUtils;

public class WeChatOAuth2AccessTokenExtractor extends DefaultOAuth2AccessTokenExtractor {
    @Override
    public WeChatOAuth2AccessToken applicationJsonExtract(String body) {
        WeChatOAuth2AccessToken oAuth2AccessToken = JacksonUtils.snakeCaseConversion(body, WeChatOAuth2AccessToken.class);
        if (oAuth2AccessToken.getAccessToken() == null || oAuth2AccessToken.getAccessToken().isEmpty()) {
            throw new OAuthException("Response body is incorrect. Can't extract a 'access_token' from this: '" + body + "'");
        }
        return oAuth2AccessToken;
    }

    @Override
    public WeChatOAuth2AccessToken extract(HttpResponse response) throws RuntimeException {
        return (WeChatOAuth2AccessToken) super.extract(response);
    }
}
