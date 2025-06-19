package org.rdlinux.ezsecurity.shiro.security.client.impl.ezoauth2;

import lombok.Getter;
import lombok.Setter;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.oauth2.accesstoken.AccessTokenRequestScheme;
import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.constants.OAuthConstants;
import org.rdlinux.ezsecurity.oauth2.profile.OauthResource;
import org.rdlinux.ezsecurity.oauth2.profile.ProfileRequestScheme;
import org.rdlinux.ezsecurity.oauth2.service.impl.DefaultOauth2Service;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.luava.servlet.HttpServletUtils;

import javax.servlet.http.HttpServletRequest;
import java.util.HashMap;
import java.util.Map;

@Getter
@Setter
public class EzOauth2Service extends DefaultOauth2Service {
    private String feUrl;
    private String beUrl;
    /**
     * 自动计算回调地址
     */
    private boolean computeCallbackUrl = false;
    /**
     * 系统访问路径前缀
     */
    private String ctx = "";
    /**
     * 回调api
     */
    private String redirectApi = "/callback";

    public EzOauth2Service(String clientId, String clientSecret, String feUrl, String beUrl) {
        this.setClientId(clientId);
        this.setClientSecret(clientSecret);
        this.setScope("base");
        this.setState(AuthConstant.USER_OAUTH2_AUTH_TYPE);
        this.feUrl = feUrl;
        this.beUrl = beUrl;
        if (this.feUrl.endsWith("/")) {
            this.setAuthorizationBaseUrl(feUrl + "app/oauth2/authorize");
        } else {
            this.setAuthorizationBaseUrl(feUrl + "/app/oauth2/authorize");
        }
        if (this.beUrl.endsWith("/")) {
            this.setAccessTokenEndpoint(beUrl + "api/oauth2/grantCodeDisplaceToken");
            this.setResourceUrl(beUrl + "api/oauth2/getUserInfo");
        } else {
            this.setAccessTokenEndpoint(beUrl + "/api/oauth2/grantCodeDisplaceToken");
            this.setResourceUrl(beUrl + "/api/oauth2/getUserInfo");
        }
        this.setAccessTokenRequestScheme(new AccessTokenRequestScheme("POST", Boolean.TRUE, Boolean.TRUE));
        this.setProfileRequestScheme(new ProfileRequestScheme("Authorization", true));
        this.setAccessTokenExtractor(new EzOAuth2AccessTokenExtractor());
        this.setProfileExtractor(new EzOAuth2ProfileExtractor());
    }


    @Override
    public OAuth2AccessToken getAccessToken(String code) {
        if (code == null || code.isEmpty()) {
            throw new IllegalArgumentException("code can not be null");
        }
        Map<String, Object> params = new HashMap<>();
        params.put("clientId", this.getClientId());
        params.put("clientSecret", this.getClientSecret());
        params.put(OAuthConstants.CODE, code);
        params.put("redirectUri", this.getRedirectUri());
        params.put("grantType", this.getGrantType());
        params.put(OAuthConstants.SCOPE, this.getScope());
        CloseableHttpResponse response = this.sendAccessTokenRequest(this.getAccessTokenRequestScheme().getMethod(),
                this.getAccessTokenEndpoint(), null, params, this.getAccessTokenRequestScheme().isUseFormData());
        return this.getAccessTokenExtractor().extract(response);
    }

    @Override
    public EzOauth2Resource getOauthResource(OAuth2AccessToken accessToken) {
        OauthResource oauthResource = super.getOauthResource(accessToken);
        return (EzOauth2Resource) oauthResource;
    }

    @Override
    public String getRedirectUri() {
        HttpServletRequest request = EzSecurityContent.getRequest();
        if (this.isComputeCallbackUrl() && request != null) {
            String useCtx = this.getCtx();
            if (useCtx.equals("/")) {
                useCtx = "";
            }
            if (useCtx.endsWith("/")) {
                useCtx = useCtx.substring(0, useCtx.length() - 1);
            }
            String userRedirectApi = this.getRedirectApi();
            if (!userRedirectApi.startsWith("/")) {
                userRedirectApi = "/" + userRedirectApi;
            }
            return HttpServletUtils.getOrigin(request) + useCtx + userRedirectApi;
        } else {
            return super.getRedirectUri();
        }
    }
}
