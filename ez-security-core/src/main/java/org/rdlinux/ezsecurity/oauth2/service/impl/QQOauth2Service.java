package org.rdlinux.ezsecurity.oauth2.service.impl;

import org.apache.http.HttpEntity;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.util.EntityUtils;
import org.rdlinux.ezsecurity.oauth2.accesstoken.AccessTokenRequestScheme;
import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.exception.OAuthException;
import org.rdlinux.ezsecurity.oauth2.profile.ProfileRequestScheme;
import org.rdlinux.ezsecurity.oauth2.profile.extractor.impl.QQOAuth2ProfileExtractor;
import org.rdlinux.ezsecurity.oauth2.profile.impl.QQOauthResource;
import org.rdlinux.ezsecurity.utils.Assert;
import org.rdlinux.luava.http.HttpRequestSpec;
import org.rdlinux.luava.json.JacksonUtils;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/**
 * qq oauth2 service
 */
public class QQOauth2Service extends DefaultOauth2Service {
    public QQOauth2Service(String clientId, String clientSecret, String redirectUri) {
        Assert.notNull(clientId, "clientId can not be null");
        Assert.notNull(clientSecret, "clientSecret can not be null");
        Assert.notNull(redirectUri, "redirectUri can not be null");
        this.setClientId(clientId);
        this.setClientSecret(clientSecret);
        this.setScope("get_user_info");
        this.setAuthorizationBaseUrl("https://graph.qq.com/oauth2.0/authorize");
        this.setAccessTokenEndpoint("https://graph.qq.com/oauth2.0/token");
        this.setAccessTokenRequestScheme(AccessTokenRequestScheme.GET);
        this.setProfileRequestScheme(ProfileRequestScheme.URL);
        this.setRedirectUri(redirectUri);
        this.setResourceUrl("https://graph.qq.com/oauth2.0/me");
        this.setProfileExtractor(new QQOAuth2ProfileExtractor());
    }

    /**
     * 初始化用户信息
     */
    private QQOauthResource initUserInfo(OAuth2AccessToken accessToken, String openId) {
        Map<String, String> urlParam = new HashMap<>();
        urlParam.put("access_token", accessToken.getAccessToken());
        urlParam.put("oauth_consumer_key", this.getClientId());
        urlParam.put("openid", openId);
        urlParam.put("format", "json");
        String body;
        try (CloseableHttpResponse response = this.getHttpRequestUtils().execute(HttpRequestSpec
                .builder(HttpGet.METHOD_NAME, "https://graph.qq.com/user/get_user_info")
                .query(urlParam).build())) {
            HttpEntity entity = response.getEntity();
            body = EntityUtils.toString(entity);
            EntityUtils.consume(entity);
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
        QQOauthResource userInfo = JacksonUtils.conversion(body, QQOauthResource.class);
        if (userInfo.getRet() != null && userInfo.getRet() != 0) {
            throw new OAuthException(userInfo.getMsg());
        }
        userInfo.setOpenId(openId);
        return userInfo;
    }

    @Override
    public QQOauthResource getOauthResource(OAuth2AccessToken accessToken) {
        QQOauthResource profile = (QQOauthResource) super.getOauthResource(accessToken);
        profile = this.initUserInfo(accessToken, profile.getOpenId());
        return profile;
    }

    @Override
    public String getGrantType() {
        return "authorization_code";
    }
}
