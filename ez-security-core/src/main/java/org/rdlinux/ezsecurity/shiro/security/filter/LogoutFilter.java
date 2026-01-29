package org.rdlinux.ezsecurity.shiro.security.filter;

import lombok.Getter;
import lombok.Setter;
import org.apache.shiro.SecurityUtils;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.web.servlet.AdviceFilter;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;

/**
 * 该拦截器用于用户退出登录
 */
@Setter
@Getter
public class LogoutFilter extends AdviceFilter {
    public static final String name = "logout";
    private String loginUrl = "/";


    @Override
    protected boolean preHandle(ServletRequest request, ServletResponse response) {
        Subject subject = SecurityUtils.getSubject();
        if (subject.isAuthenticated()) {
            subject.logout();
        }
        return false;
    }
}
