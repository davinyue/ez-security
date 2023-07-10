package org.rdlinux.ezsecurity.shiro.security.filter;

import lombok.Getter;
import lombok.Setter;
import org.apache.shiro.web.servlet.AdviceFilter;
import org.rdlinux.Ret;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.luava.servlet.HttpServletUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * 该拦截器用于返回登录地址
 */
@Setter
@Getter
public class LoginFilter extends AdviceFilter {
    public static final String name = "login";

    @Override
    protected boolean preHandle(ServletRequest request, ServletResponse response) throws Exception {
        HttpServletRequest httpServletRequest = (HttpServletRequest) request;
        AuthClient currentClient = EzSecurityContent.getCurrentClient();
        String loginUrl = currentClient.getAuthUrl(request);
        if (HttpServletUtils.isAjax(httpServletRequest)) {
            HttpServletUtils.responseJson(httpServletRequest, (HttpServletResponse) response,
                    EzSecurityContent.getResponseRetConvert().convert(Ret.success(loginUrl),
                            (HttpServletRequest) request));
        } else {
            ((HttpServletResponse) response).sendRedirect(loginUrl);
        }
        return false;
    }
}
