package org.rdlinux.ezsecurity.oauth2.service.impl;

import com.alipay.api.AlipayApiException;
import com.alipay.api.AlipayClient;
import com.alipay.api.DefaultAlipayClient;
import com.alipay.api.request.AlipaySystemOauthTokenRequest;
import com.alipay.api.request.AlipayUserInfoShareRequest;
import com.alipay.api.response.AlipaySystemOauthTokenResponse;
import com.alipay.api.response.AlipayUserInfoShareResponse;
import com.fasterxml.jackson.core.type.TypeReference;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.oauth2.accesstoken.AliPayOAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.constants.OAuthConstants;
import org.rdlinux.ezsecurity.oauth2.profile.OauthResource;
import org.rdlinux.ezsecurity.oauth2.profile.impl.DefaultOauthResource;
import org.rdlinux.ezsecurity.utils.Assert;
import org.rdlinux.luava.json.JacksonUtils;

import java.util.Map;

public class AliPayOauth2Service extends DefaultOauth2Service {
    private static final String aliPayGateway = "https://openapi.alipay.com/gateway.do";
    private final AlipayClient alipayClient;

    public AliPayOauth2Service(String clientId, String clientSecret, String aliPayPublicKey) {
        Assert.notNull(clientId, "clientId can not be null");
        Assert.notNull(clientSecret, "clientSecret can not be null");
        Assert.notNull(aliPayPublicKey, "aliPayPublicKey can not be null");
        this.setScope("auth_user");
        this.setClientId(clientId);
        this.setClientSecret(clientSecret);
        this.setAuthorizationBaseUrl("https://openauth.alipay.com/oauth2/publicAppAuthorize.htm");
        this.setAccessTokenEndpoint("https://openauth.alipay.com/oauth2/publicAppAuthorize.htm");
        this.alipayClient = new DefaultAlipayClient(aliPayGateway, clientId, clientSecret, "JSON",
                "UTF-8", aliPayPublicKey, "RSA2");
    }

    /**
     * 获取登陆地址url参数
     */
    @Override
    protected Map<String, String> getAuthorizationBaseUrlParams(Map<String, String> customParam) {
        Map<String, String> authorizationBaseUrlParams = super.getAuthorizationBaseUrlParams(customParam);
        authorizationBaseUrlParams.put("app_id", this.getClientId());
        authorizationBaseUrlParams.remove(OAuthConstants.CLIENT_ID);
        authorizationBaseUrlParams.remove(OAuthConstants.RESPONSE_TYPE);
        return authorizationBaseUrlParams;
    }

    @Override
    public String getGrantType() {
        return "authorization_code";
    }

    @Override
    public AliPayOAuth2AccessToken getAccessToken(String code) {
        AlipaySystemOauthTokenRequest request = new AlipaySystemOauthTokenRequest();
        request.setCode(code);
        request.setGrantType(this.getGrantType());
        try {
            AlipaySystemOauthTokenResponse oauthTokenResponse = this.alipayClient.execute(request);
            return new AliPayOAuth2AccessToken(oauthTokenResponse);
        } catch (AlipayApiException e) {
            throw new ErrorCodeException(500, e.getMessage());
        }
    }

    @Override
    public OauthResource getOauthResource(OAuth2AccessToken accessToken) {
        AlipayUserInfoShareRequest request = new AlipayUserInfoShareRequest();
        try {
            AlipayUserInfoShareResponse response = this.alipayClient.execute(request, accessToken.getAccessToken());
            OauthResource defaultProfile = new DefaultOauthResource();
            defaultProfile.getAttributes().put("openId", ((AliPayOAuth2AccessToken) accessToken).getUserId());
            if (response.isSuccess()) {
                defaultProfile.getAttributes().putAll(JacksonUtils.conversion(defaultProfile,
                        new TypeReference<Map<String, Object>>() {
                        }));
            }
            return defaultProfile;
        } catch (AlipayApiException e) {
            throw new ErrorCodeException(500, e.getMessage());
        }
    }
}