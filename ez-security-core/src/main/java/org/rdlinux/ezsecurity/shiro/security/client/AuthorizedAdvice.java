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
     * 当请求被拒绝时, 可以重定向到登录页面或者返回固定json
     */
    default void onUnauthorized(ServletRequest request, ServletResponse response) {
        if (HttpServletUtils.isAjax((HttpServletRequest) request)) {
            this.onAjaxUnAuthorized(request, response);
        } else {
            this.onOtherUnAuthorized(request, response);
        }
    }

    /**
     * 当执行自动认证异常时,在此接口中可以清理无效cookie, 或者其它无效凭证, 不可直接返回数据和重定向
     */
    default void onAutoAuthorizedException(Throwable exception, ServletRequest request, ServletResponse response) {
    }

    /**
     * 当认证通过时
     */
    default void onAuthorized(ServletRequest request) {

    }
}
