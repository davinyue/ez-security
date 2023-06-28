package org.rdlinux.ezsecurity.shiro.authz.aop;

import org.apache.shiro.aop.AnnotationResolver;
import org.apache.shiro.aop.MethodInvocation;
import org.apache.shiro.authz.AuthorizationException;
import org.apache.shiro.authz.aop.AuthorizingAnnotationHandler;
import org.apache.shiro.authz.aop.AuthorizingAnnotationMethodInterceptor;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;

public class CustomAuthenticatedAnnotationMethodInterceptor extends AuthorizingAnnotationMethodInterceptor {
    public CustomAuthenticatedAnnotationMethodInterceptor() {
        super(new CustomAuthenticatedAnnotationHandler());
    }

    public CustomAuthenticatedAnnotationMethodInterceptor(AnnotationResolver resolver) {
        super(new CustomAuthenticatedAnnotationHandler(), resolver);
    }

    @Override
    public void assertAuthorized(MethodInvocation mi) throws AuthorizationException {
        try {
            ((AuthorizingAnnotationHandler) this.getHandler()).assertAuthorized(this.getAnnotation(mi));
        } catch (AuthorizationException ae) {
            if (ae.getCause() == null) {
                ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
                ae.initCause(new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                        errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated())));
            }
            throw ae;
        }
    }
}
