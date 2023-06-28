package org.rdlinux.ezsecurity.shiro.security.client;

import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.luava.servlet.HttpServletUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;

/**
 * 认证事件
 */
public interface AuthorizedAdvice {
    default void onAjaxUnAuthorized(ServletRequest request, ServletResponse response) {
        ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
        throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
    }

    default void onOtherUnAuthorized(ServletRequest request, ServletResponse response) {
        this.onAjaxUnAuthorized(request, response);
    }

    /**
     * 当认证失败时
     */
    default void onUnauthorized(ServletRequest request, ServletResponse response) {
        if (HttpServletUtils.isAjax((HttpServletRequest) request)) {
            this.onAjaxUnAuthorized(request, response);
        } else {
            this.onOtherUnAuthorized(request, response);
        }
    }
}
