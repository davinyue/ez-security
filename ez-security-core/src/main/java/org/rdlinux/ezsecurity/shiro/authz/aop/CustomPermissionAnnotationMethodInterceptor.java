package org.rdlinux.ezsecurity.shiro.authz.aop;

import org.apache.shiro.aop.MethodInvocation;
import org.apache.shiro.authz.AuthorizationException;
import org.apache.shiro.authz.UnauthorizedException;
import org.apache.shiro.authz.aop.AuthorizingAnnotationHandler;
import org.apache.shiro.authz.aop.PermissionAnnotationMethodInterceptor;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.constant.ErrorConstant;

public class CustomPermissionAnnotationMethodInterceptor extends PermissionAnnotationMethodInterceptor {
    @Override
    public void assertAuthorized(MethodInvocation mi) throws AuthorizationException {
        try {
            ((AuthorizingAnnotationHandler) this.getHandler()).assertAuthorized(this.getAnnotation(mi));
        } catch (AuthorizationException ae) {
            if (ae.getCause() == null) {
                if (ae instanceof UnauthorizedException) {
                    ae.initCause(new ErrorCodeException(ErrorConstant.UN_AUTHORIZED,
                            ErrorConstant.getMsg(ErrorConstant.UN_AUTHORIZED)));
                } else {
                    ae.initCause(new ErrorCodeException(ErrorConstant.UN_AUTHENTICATED,
                            ErrorConstant.getMsg(ErrorConstant.UN_AUTHENTICATED)));
                }
            }
            throw ae;
        }
    }
}
