package org.rdlinux.ezsecurity.shiro.security.client;

import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;

public interface ClientAdvice {
    /**
     * 当未找到client时
     */
    default void onNoClientFind(ServletRequest request, ServletResponse response) {
        ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
        throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
    }
}
