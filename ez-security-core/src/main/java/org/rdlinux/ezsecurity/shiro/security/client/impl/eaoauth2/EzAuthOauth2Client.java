package org.rdlinux.ezsecurity.shiro.security.client.impl.eaoauth2;

import org.rdlinux.Ret;
import org.rdlinux.ezsecurity.constant.AuthConstant;
import org.rdlinux.ezsecurity.shiro.security.client.impl.oauth2.Oauth2Client;
import org.rdlinux.ezsecurity.shiro.security.profile.SubjectProfile;
import org.rdlinux.luava.servlet.HttpServletUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.util.HashMap;
import java.util.Map;

/**
 * 易认证oauth2认证
 */
public class EzAuthOauth2Client extends Oauth2Client {
    /**
     * @param feUrl 易认证前端地址
     * @param beUrl 易认证后端地址
     */
    public EzAuthOauth2Client(String clientId, String clientSecret, String callbackApi, String feUrl, String beUrl) {
        EzOauth2Service oauth2Service = new EzOauth2Service(clientId, clientSecret, feUrl, beUrl, callbackApi);
        this.setName(AuthConstant.USER_OAUTH2_AUTH_TYPE);
        this.setOauth2Service(oauth2Service);
        this.setProfileCreator(new EzOauth2ProfileCreator(oauth2Service));
    }

    @Override
    public boolean signInAfter(SubjectProfile profile, ServletRequest request, ServletResponse response) {
        Cookie cookie = new Cookie(AuthConstant.USER_AUTH_TOKEN_NAME,
                (String) profile.getAttributes().get("userToken"));
        cookie.setPath("/");
        Long userTokenExpiresIn = profile.getAttribute("userTokenExpiresIn");
        if (userTokenExpiresIn != null) {
            long maxAge = userTokenExpiresIn - System.currentTimeMillis();
            //提前两分钟失效
            cookie.setMaxAge((int) maxAge / 1000 - 120);
        }
        ((HttpServletResponse) response).addCookie(cookie);
        if (!HttpServletUtils.isAjax((HttpServletRequest) request)) {
            super.signInAfter(profile, request, response);
        } else {
            Map<String, Object> data = new HashMap<>();
            data.put("id", profile.getId());
            data.put("token", profile.getAttributes().get("userToken"));
            data.put("userTokenExpiresIn", userTokenExpiresIn);
            HttpServletUtils.responseJson((HttpServletRequest) request, (HttpServletResponse) response,
                    Ret.success(data));
        }
        return false;
    }
}
