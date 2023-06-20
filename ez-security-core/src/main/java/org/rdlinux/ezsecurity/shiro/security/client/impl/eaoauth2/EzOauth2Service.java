package org.rdlinux.ezsecurity.shiro.security.client.impl.eaoauth2;

import lombok.Getter;
import lombok.Setter;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.oauth2.accesstoken.AccessTokenRequestScheme;
import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.profile.OauthResource;
import org.rdlinux.ezsecurity.oauth2.profile.ProfileRequestScheme;
import org.rdlinux.ezsecurity.oauth2.service.impl.DefaultOauth2Service;

@Getter
@Setter
public class EzOauth2Service extends DefaultOauth2Service {
    private String feUrl;
    private String beUrl;

    public EzOauth2Service(String clientId, String clientSecret, String feUrl, String beUrl, String redirectUri) {
        this.setClientId(clientId);
        this.setClientSecret(clientSecret);
        this.setScope("base");
        this.setRedirectUri(redirectUri);
        this.setState(AuthConstant.USER_OAUTH2_AUTH_TYPE);
        this.feUrl = feUrl;
        this.beUrl = beUrl;
        if (this.feUrl.endsWith("/")) {
            this.setAuthorizationBaseUrl(feUrl + "oauth2/authorize");
        } else {
            this.setAuthorizationBaseUrl(feUrl + "/oauth2/authorize");
        }
        if (this.beUrl.endsWith("/")) {
            this.setAccessTokenEndpoint(beUrl + "api/oauth2/token");
            this.setResourceUrl(beUrl + "api/oauth2/getUserAuthInfo");
        } else {
            this.setAccessTokenEndpoint(beUrl + "/api/oauth2/token");
            this.setResourceUrl(beUrl + "/api/oauth2/getUserAuthInfo");
        }
        this.setAccessTokenRequestScheme(AccessTokenRequestScheme.GET);
        this.setProfileRequestScheme(new ProfileRequestScheme("accessToken", false));
        this.setAccessTokenExtractor(new EzOAuth2AccessTokenExtractor());
        this.setProfileExtractor(new EzOAuth2ProfileExtractor());
    }

    @Override
    public EzOauth2Resource getOauthResource(OAuth2AccessToken accessToken) {
        OauthResource oauthResource = super.getOauthResource(accessToken);
        return (EzOauth2Resource) oauthResource;
    }
}
