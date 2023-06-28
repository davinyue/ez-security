package org.rdlinux.ezsecurity.shiro.authz.aop;

import org.apache.shiro.aop.MethodInvocation;
import org.apache.shiro.authz.AuthorizationException;
import org.apache.shiro.authz.UnauthorizedException;
import org.apache.shiro.authz.aop.AuthorizingAnnotationHandler;
import org.apache.shiro.authz.aop.RoleAnnotationMethodInterceptor;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;

public class CustomRoleAnnotationMethodInterceptor extends RoleAnnotationMethodInterceptor {
    @Override
    public void assertAuthorized(MethodInvocation mi) throws AuthorizationException {
        try {
            ((AuthorizingAnnotationHandler) this.getHandler()).assertAuthorized(this.getAnnotation(mi));
        } catch (AuthorizationException ae) {
            if (ae.getCause() == null) {
                ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
                if (ae instanceof UnauthorizedException) {
                    ae.initCause(new ErrorCodeException(errorConstantHolder.getUnAuthorized(),
                            errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthorized())));
                } else {
                    ae.initCause(new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                            errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated())));
                }
            }
            throw ae;
        }
    }
}
