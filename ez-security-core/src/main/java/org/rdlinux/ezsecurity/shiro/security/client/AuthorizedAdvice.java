package org.rdlinux.ezsecurity.shiro.security.client;

import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.constant.ErrorConstant;
import org.rdlinux.luava.servlet.HttpServletUtils;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;

/**
 * 认证事件
 */
public interface AuthorizedAdvice {
    default void onAjaxUnAuthorized(ServletRequest request, ServletResponse response) {
        throw new ErrorCodeException(ErrorConstant.UN_AUTHENTICATED,
                ErrorConstant.getMsg(ErrorConstant.UN_AUTHENTICATED));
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
