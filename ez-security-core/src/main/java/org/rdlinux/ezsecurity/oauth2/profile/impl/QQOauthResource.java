package org.rdlinux.ezsecurity.oauth2.profile.impl;

import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class QQOauthResource extends DefaultOauthResource {
    private static final long serialVersionUID = -4059725212043196015L;
    private String openId;
    /**
     * 用户在QQ空间的昵称
     */
    private String nickname;
    /**
     * 大小为30×30像素的QQ空间头像URL
     */
    private String figureurl;
    /**
     * 大小为50×50像素的QQ空间头像URL
     */
    private String figureurl_1;
    /**
     * 大小为100×100像素的QQ空间头像URL
     */
    private String figureurl_2;
    /**
     * 大小为40×40像素的QQ头像URL
     */
    private String figureurl_qq_1;
    /**
     * 大小为100×100像素的QQ头像URL。需要注意，不是所有的用户都拥有QQ的100x100的头像，但40x40像素则是一定会有
     */
    private String figureurl_qq_2;
    /**
     * 性别，如果获取不到则默认返回"男"
     */
    private String gender;
    /**
     * 状态码
     */
    private Integer ret;
    /**
     * 错误信息
     */
    private String msg;

    /**
     * 获取高清头像
     */
    public String getHDHeadImgUrl() {
        if (this.figureurl_qq_2 != null) {
            return this.figureurl_qq_2;
        } else if (this.figureurl_2 != null) {
            return this.figureurl_2;
        } else if (this.figureurl_1 != null) {
            return this.figureurl_1;
        } else if (this.figureurl_qq_1 != null) {
            return this.figureurl_qq_1;
        } else {
            return this.figureurl;
        }
    }
}
