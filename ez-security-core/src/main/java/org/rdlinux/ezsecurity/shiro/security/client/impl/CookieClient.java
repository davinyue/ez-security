package org.rdlinux.ezsecurity.shiro.security.client.impl;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.apache.shiro.util.Assert;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.impl.CookieCredentialsExtractor;
import org.rdlinux.ezsecurity.shiro.security.profile.ProfileCreator;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;

@Getter
@Setter
@NoArgsConstructor
public class CookieClient extends NormalBaseClient {
    private String cookieName;

    public CookieClient(String name, String cookieName, ProfileCreator profileCreator) {
        this.setName(name);
        this.cookieName = cookieName;
        this.setCredentialsExtractor(new CookieCredentialsExtractor(this.cookieName));
        this.setProfileCreator(profileCreator);
    }

    @Override
    public void onAutoAuthorizedException(Throwable exception, ServletRequest request, ServletResponse response) {
        Cookie cookie = new Cookie(this.getCookieName(), null);
        //会话级cookie，关闭浏览器失效
        cookie.setMaxAge(-1);
        cookie.setPath("/");
        ((HttpServletResponse) response).addCookie(cookie);
    }

    @Override
    public void init() {
        super.init();
        Assert.notNull(this.getAuthType(), "name can not be null");
        Assert.notNull(this.cookieName, "cookieName can not be null");
    }
}
