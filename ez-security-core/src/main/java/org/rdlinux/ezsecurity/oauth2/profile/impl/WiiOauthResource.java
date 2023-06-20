package org.rdlinux.ezsecurity.oauth2.profile.impl;

import lombok.Getter;
import lombok.Setter;

@Setter
@Getter
public class WiiOauthResource extends DefaultOauthResource {
    private static final long serialVersionUID = 6259343793213939770L;
    /**
     * 用户oss唯一id
     */
    private String uid;
    /**
     * 用户openId
     */
    private String open_id;
    /**
     * oss sesssion id
     */
    private String skey;
    /**
     * 会话有效期，单位秒
     */
    private Integer expires_in;
}
