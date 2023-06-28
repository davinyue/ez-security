package org.rdlinux.ezsecurity.shiro.authz.aop;

import org.apache.shiro.authz.UnauthenticatedException;
import org.apache.shiro.authz.annotation.RequiresAuthentication;
import org.apache.shiro.authz.aop.AuthenticatedAnnotationHandler;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.utils.SubjectUtils;

import java.lang.annotation.Annotation;

public class CustomAuthenticatedAnnotationHandler extends AuthenticatedAnnotationHandler {
    @Override
    public void assertAuthorized(Annotation a) throws UnauthenticatedException {
        if (a instanceof RequiresAuthentication && !this.isAccessAllowed()) {
            //设置当前请求需要登录
            EzSecurityContent.needLogin();
            ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
            throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                    errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
        }
    }

    protected boolean isAccessAllowed() {
        AuthClient currentClient = EzSecurityContent.getCurrentClient();
        if (currentClient == null) {
            return false;
        }
        boolean shrioIsAccess = this.getSubject().isAuthenticated();
        if (currentClient.lazyAuth()) {
            return shrioIsAccess;
        } else {
            return shrioIsAccess && SubjectUtils.getSessionProfile() != null;
        }
    }
}
