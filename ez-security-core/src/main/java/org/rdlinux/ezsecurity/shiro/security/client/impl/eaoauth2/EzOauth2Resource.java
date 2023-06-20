package org.rdlinux.ezsecurity.shiro.security.client.impl.eaoauth2;

import lombok.Getter;
import lombok.Setter;
import org.rdlinux.ezsecurity.oauth2.profile.impl.DefaultOauthResource;

@Getter
@Setter
public class EzOauth2Resource extends DefaultOauthResource {
    private static final long serialVersionUID = 1737598350442900164L;
    /**
     * userId
     */
    private String userId;
    /**
     * userToken
     */
    private String userToken;
    /**
     * 过期时间戳, 毫秒
     */
    private long userTokenExpiresIn;
}
