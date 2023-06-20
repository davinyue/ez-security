package org.rdlinux.ezsecurity.shiro.security.credentials.extractor.impl;

import org.apache.shiro.util.Assert;
import org.rdlinux.ezsecurity.shiro.security.credentials.Credentials;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.CredentialsExtractor;

import javax.servlet.ServletRequest;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;

public class CookieCredentialsExtractor implements CredentialsExtractor {
    private String cookieName;

    public CookieCredentialsExtractor(String cookieName) {
        Assert.notNull(cookieName, "cookieName can not be null");
        this.cookieName = cookieName;
    }

    @Override
    public Credentials extract(ServletRequest request) {
        Cookie[] cookies = ((HttpServletRequest) request).getCookies();
        String paramValue = null;
        if (cookies != null) {
            for (Cookie cookie : cookies) {
                if (cookie.getName().equals(this.cookieName)) {
                    paramValue = cookie.getValue();
                    if (paramValue != null && !paramValue.isEmpty()) {
                        break;
                    }
                }
            }
        }
        if (paramValue != null && !paramValue.isEmpty()) {
            return new Credentials(paramValue);
        }
        return null;
    }
}
