package org.rdlinux.ezsecurity.shiro.security.client;

import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.constant.ErrorConstant;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;

public interface ClientAdvice {
    /**
     * 当未找到client时
     */
    default void onNoClientFind(ServletRequest request, ServletResponse response) {
        throw new ErrorCodeException(ErrorConstant.UN_AUTHENTICATED,
                ErrorConstant.getMsg(ErrorConstant.UN_AUTHENTICATED));
    }
}
