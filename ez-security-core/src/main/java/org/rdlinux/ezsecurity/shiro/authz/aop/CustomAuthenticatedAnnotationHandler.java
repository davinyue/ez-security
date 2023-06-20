package org.rdlinux.ezsecurity.shiro.authz.aop;

import org.apache.shiro.authz.UnauthenticatedException;
import org.apache.shiro.authz.annotation.RequiresAuthentication;
import org.apache.shiro.authz.aop.AuthenticatedAnnotationHandler;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.constant.ErrorConstant;
import org.rdlinux.ezsecurity.shiro.content.ClientContent;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.utils.SubjectUtils;

import java.lang.annotation.Annotation;

public class CustomAuthenticatedAnnotationHandler extends AuthenticatedAnnotationHandler {
    @Override
    public void assertAuthorized(Annotation a) throws UnauthenticatedException {
        if (a instanceof RequiresAuthentication && !this.isAccessAllowed()) {
            //设置当前请求需要登录
            ClientContent.needLogin();
            throw new ErrorCodeException(ErrorConstant.UN_AUTHENTICATED,
                    ErrorConstant.getMsg(ErrorConstant.UN_AUTHENTICATED));
        }
    }

    protected boolean isAccessAllowed() {
        AuthClient currentClient = ClientContent.getCurrentClient();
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
