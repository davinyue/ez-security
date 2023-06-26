package org.rdlinux.ezsecurity.oauth2.accesstoken;

import com.alipay.api.response.AlipaySystemOauthTokenResponse;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
public class AliPayOAuth2AccessToken extends OAuth2AccessToken {
    private static final long serialVersionUID = -7186505762172299617L;
    private String userId;

    public AliPayOAuth2AccessToken(AlipaySystemOauthTokenResponse oauthTokenResponse) {
        this.setUserId(oauthTokenResponse.getUserId());
        this.setAccessToken(oauthTokenResponse.getAccessToken());
        this.setRefreshToken(oauthTokenResponse.getRefreshToken());
        this.setTokenType(oauthTokenResponse.getAuthTokenType());
        this.setExpiresIn(Integer.parseInt(oauthTokenResponse.getExpiresIn()));
    }
}
