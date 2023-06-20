package org.rdlinux.ezsecurity.shiro.authz.aop;

import org.apache.shiro.aop.AnnotationResolver;
import org.apache.shiro.aop.MethodInvocation;
import org.apache.shiro.authz.AuthorizationException;
import org.apache.shiro.authz.aop.AuthorizingAnnotationHandler;
import org.apache.shiro.authz.aop.AuthorizingAnnotationMethodInterceptor;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.constant.ErrorConstant;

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
                ae.initCause(new ErrorCodeException(ErrorConstant.UN_AUTHENTICATED,
                        ErrorConstant.getMsg(ErrorConstant.UN_AUTHENTICATED)));
            }
            throw ae;
        }
    }
}
