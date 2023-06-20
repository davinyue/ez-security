package org.rdlinux.ezsecurity.oauth2.accesstoken;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

@Getter
@Setter
@NoArgsConstructor
public class WeChatOAuth2AccessToken extends OAuth2AccessToken {
    private static final long serialVersionUID = -2078712285738556386L;
    /**
     * 授权用户唯一标识
     */
    private String openid;
    /**
     * 当且仅当该网站应用已获得该用户的userinfo授权时，才会出现该字段
     */
    private String unionid;
    private Integer errcode;
    private String errmsg;
}
