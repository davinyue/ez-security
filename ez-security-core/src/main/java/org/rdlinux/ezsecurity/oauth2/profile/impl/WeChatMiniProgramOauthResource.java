package org.rdlinux.ezsecurity.oauth2.profile.impl;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class WeChatMiniProgramOauthResource extends DefaultOauthResource {
    private static final long serialVersionUID = -4059725212043196016L;
    /**
     * 普通用户的标识，对当前开发者帐号唯一
     */
    private String openid;
    /**
     * 会话密钥
     */
    private String session_key;
    /**
     * 用户统一标识。针对一个微信开放平台帐号下的应用，同一用户的unionid是唯一的。
     */
    private String unionid;
    /**
     * 错误码
     */
    private Integer errcode;
    /**
     * 错误信息
     */
    private String errmsg;
}
