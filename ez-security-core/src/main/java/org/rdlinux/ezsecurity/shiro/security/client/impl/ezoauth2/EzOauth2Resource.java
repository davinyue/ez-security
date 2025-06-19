package org.rdlinux.ezsecurity.shiro.security.client.impl.ezoauth2;

import lombok.Getter;
import lombok.Setter;
import lombok.experimental.FieldNameConstants;
import org.rdlinux.ezsecurity.oauth2.profile.impl.DefaultOauthResource;

@Getter
@Setter
@FieldNameConstants
public class EzOauth2Resource extends DefaultOauthResource {
    private static final long serialVersionUID = 1737598350442900164L;
    /**
     * userId
     */
    private String userId;
    /**
     * 用户名称
     */
    private String userName;
    /**
     * userToken
     */
    private String userToken;
    /**
     * 过期时间戳, 毫秒
     */
    private long userTokenExpiresIn;
    /**
     * 用户邮箱
     */
    private String email;
    /**
     * 用户电话
     */
    private String phone;
    /**
     * 用户账户
     */
    private String account;
}
