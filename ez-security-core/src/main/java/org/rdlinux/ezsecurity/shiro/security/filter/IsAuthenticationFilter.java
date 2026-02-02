package org.rdlinux.ezsecurity.shiro.security.filter;

import lombok.Getter;
import lombok.Setter;
import org.apache.shiro.SecurityUtils;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.web.servlet.AdviceFilter;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.Ret;
import org.rdlinux.ezsecurity.ResponseRetConvert;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.luava.servlet.HttpServletUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * 判断用户是否登录
 */
@Setter
@Getter
public class IsAuthenticationFilter extends AdviceFilter {
    public static final String NAME = "isAuthc";

    @Override
    protected boolean preHandle(ServletRequest request, ServletResponse response) {
        Subject subject = SecurityUtils.getSubject();
        if (subject.isAuthenticated()) {
            ResponseRetConvert retConvert = EzSecurityContent.getResponseRetConvert();
            Object ret = retConvert.convert(Ret.success(), (HttpServletRequest) request);
            HttpServletUtils.responseJson((HttpServletRequest) request, (HttpServletResponse) response, ret);
        } else {
            ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
            throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                    errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
        }
        return false;
    }
}
