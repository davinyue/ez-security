package org.rdlinux.ezsecurity.oauth2.service.impl;

import lombok.Getter;
import lombok.Setter;
import org.apache.http.Header;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.rdlinux.ezsecurity.oauth2.accesstoken.AccessTokenRequestScheme;
import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.accesstoken.WeChatOAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.accesstoken.extractor.impl.WeChatOAuth2AccessTokenExtractor;
import org.rdlinux.ezsecurity.oauth2.constants.OAuthConstants;
import org.rdlinux.ezsecurity.oauth2.profile.ProfileRequestScheme;
import org.rdlinux.ezsecurity.oauth2.profile.extractor.impl.WeChatOAuth2ProfileExtractor;
import org.rdlinux.ezsecurity.oauth2.profile.impl.DefaultOauthResource;
import org.rdlinux.ezsecurity.oauth2.profile.impl.WeChatOauthResource;
import org.rdlinux.ezsecurity.utils.Assert;

import java.util.HashMap;
import java.util.Map;

/**
 * 微信 oauth2 service
 */
@Getter
@Setter
public class WeChatOauth2Service extends DefaultOauth2Service {
    /**
     * 语言
     */
    private String lang = "zh-CN";

    public WeChatOauth2Service(String clientId, String clientSecret, String redirectUri) {
        Assert.notNull(clientId, "clientId can not be null");
        Assert.notNull(clientSecret, "clientSecret can not be null");
        Assert.notNull(redirectUri, "redirectUri can not be null");
        this.setClientId(clientId);
        this.setClientSecret(clientSecret);
        this.setScope("snsapi_login");
        this.setAuthorizationBaseUrl("https://open.weixin.qq.com/connect/qrconnect");
        this.setAccessTokenEndpoint("https://api.weixin.qq.com/sns/oauth2/access_token");
        this.setAccessTokenExtractor(new WeChatOAuth2AccessTokenExtractor());
        this.setAccessTokenRequestScheme(AccessTokenRequestScheme.GET);
        this.setProfileRequestScheme(ProfileRequestScheme.URL);
        this.setProfileExtractor(new WeChatOAuth2ProfileExtractor());
        this.setRedirectUri(redirectUri);
        this.setResourceUrl("https://api.weixin.qq.com/sns/userinfo");
    }

    @Override
    public String getGrantType() {
        return "authorization_code";
    }

    @Override
    protected Map<String, String> getAuthorizationBaseUrlParams(Map<String, String> customParam) {
        Map<String, String> params = super.getAuthorizationBaseUrlParams(customParam);
        params.put("appid", this.getClientId());
        params.remove(OAuthConstants.CLIENT_ID);
        return params;
    }

    @Override
    protected CloseableHttpResponse sendAccessTokenRequest(String method, String url, Map<String, Object> urlParam, Map<String, Object> bodyParam, boolean useFormData, Header... headers) {
        urlParam.remove(OAuthConstants.CLIENT_ID);
        urlParam.remove(OAuthConstants.CLIENT_SECRET);
        urlParam.remove(OAuthConstants.REDIRECT_URI);
        urlParam.remove(OAuthConstants.RESPONSE_TYPE);
        urlParam.put("appid", this.getClientId());
        urlParam.put("secret", this.getClientSecret());
        return super.sendAccessTokenRequest(method, url, urlParam, bodyParam, useFormData, headers);
    }

    @Override
    public WeChatOauthResource getOauthResource(OAuth2AccessToken accessToken) {
        WeChatOAuth2AccessToken weChatOAuth2AccessToken = (WeChatOAuth2AccessToken) accessToken;
        DefaultOauthResource defaultProfile = new DefaultOauthResource();
        defaultProfile.getAttributes().put("openid", weChatOAuth2AccessToken.getOpenid());
        defaultProfile.getAttributes().put("unionid", weChatOAuth2AccessToken.getUnionid());
        Map<String, Object> urlParam = new HashMap<>();
        urlParam.put("openid", weChatOAuth2AccessToken.getOpenid());
        urlParam.put("access_token", weChatOAuth2AccessToken.getAccessToken());
        urlParam.put("lang", this.getLang());
        CloseableHttpResponse response = this.sendProfileRequest("GET", this.getResourceUrl(), urlParam, null, false);
        return (WeChatOauthResource) this.getProfileExtractor().extract(response);
    }

    @Override
    public WeChatOAuth2AccessToken getAccessToken(String code) {
        return (WeChatOAuth2AccessToken) super.getAccessToken(code);
    }
}
