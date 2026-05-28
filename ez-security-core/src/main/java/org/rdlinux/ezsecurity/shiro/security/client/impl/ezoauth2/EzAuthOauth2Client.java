package org.rdlinux.ezsecurity.shiro.security.client.impl.ezoauth2;

import lombok.Getter;
import lombok.Setter;
import org.rdlinux.Ret;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.Oauth2Client;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.ezsecurity.utils.Assert;
import org.rdlinux.luava.servlet.HttpServletUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.util.Map;

/**
 * 易认证oauth2认证
 */
@Setter
@Getter
public class EzAuthOauth2Client extends Oauth2Client {
    /**
     * clientId
     */
    private String clientId;
    /**
     * clientSecret
     */
    private String clientSecret;
    /**
     * 前端地址
     */
    private String feUrl;
    /**
     * 后端地址
     */
    private String beUrl;
    /**
     * 自动计算回调地址
     */
    private boolean computeRedirectUrl = true;
    /**
     * 系统访问路径前缀
     */
    private String ctx = "";

    /**
     * @param feUrl 易认证前端地址
     * @param beUrl 易认证后端地址
     */
    public EzAuthOauth2Client(String clientId, String clientSecret, String feUrl, String beUrl) {
        this.setName(AuthConstant.USER_OAUTH2_AUTH_TYPE);
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.feUrl = feUrl;
        this.beUrl = beUrl;
    }

    @Override
    public boolean signInAfter(SubjectProfile profile, ServletRequest request, ServletResponse response) {
        Map<String, Object> attributes = profile.getAttributes();
        Object userToken = attributes.get(EzOauth2Resource.Fields.userToken);
        if (userToken != null) {
            Cookie cookie = new Cookie(AuthConstant.USER_AUTH_TOKEN_NAME,
                    (String) userToken);
            cookie.setPath("/");
            Long userTokenExpiresIn = profile.getAttribute(EzOauth2Resource.Fields.userTokenExpiresIn);
            if (userTokenExpiresIn != null) {
                long maxAge = userTokenExpiresIn - System.currentTimeMillis();
                //提前两分钟失效
                cookie.setMaxAge((int) maxAge / 1000 - 120);
            }
            ((HttpServletResponse) response).addCookie(cookie);
        }
        if (!HttpServletUtils.isAjax((HttpServletRequest) request)) {
            super.signInAfter(profile, request, response);
        } else {
            String reqUrl = this.getRedirectUrlFromState((HttpServletRequest) request);
            attributes.put(AuthConstant.REQUEST_URL_PARAM, reqUrl);
            Ret<Map<String, Object>> ret = Ret.success(attributes);
            HttpServletUtils.responseJson((HttpServletRequest) request, (HttpServletResponse) response,
                    EzSecurityContent.getResponseRetConvert().convert(ret, (HttpServletRequest) request));
        }
        return false;
    }

    @Override
    public void init() {
        Assert.notEmpty(this.clientId, "clientId can not be null");
        Assert.notEmpty(this.clientSecret, "clientSecret can not be null");
        Assert.notEmpty(this.feUrl, "feUrl can not be null");
        Assert.notEmpty(this.beUrl, "beUrl can not be null");
        if (this.isComputeRedirectUrl()) {
            Assert.notNull(this.getCtx(), "ctx can not be null");
            Assert.notEmpty(this.getRedirectApi(), "redirectApi can not be null");
        } else {
            Assert.notEmpty(this.getRedirectUrl(), "redirectUrl can not be null");
        }
        if (this.getScope() == null) {
            this.setScope("base");
        }
        EzOauth2Service oauth2Service = new EzOauth2Service(this.clientId, this.clientSecret, this.feUrl, this.beUrl);
        oauth2Service.setRedirectUri(this.getRedirectUrl());
        oauth2Service.setComputeCallbackUrl(this.isComputeRedirectUrl());
        oauth2Service.setCtx(this.getCtx());
        oauth2Service.setRedirectApi(this.getRedirectApi());
        oauth2Service.setScope(this.getScope());
        this.setOauth2Service(oauth2Service);
        this.setProfileCreator(new EzOauth2ProfileCreator(oauth2Service));
        super.init();
    }
}
