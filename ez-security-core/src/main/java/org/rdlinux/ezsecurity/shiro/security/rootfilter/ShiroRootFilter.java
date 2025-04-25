package org.rdlinux.ezsecurity.shiro.security.rootfilter;

import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.web.filter.mgt.FilterChainResolver;
import org.apache.shiro.web.mgt.WebSecurityManager;
import org.apache.shiro.web.servlet.AbstractShiroFilter;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.security.rootfilter.exception.handler.ShiroFilterExceptionHandler;
import org.rdlinux.ezsecurity.shiro.security.rootfilter.secutirylogic.SecurityLogic;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.concurrent.Callable;

@Setter
@Getter
@Slf4j
public class ShiroRootFilter extends AbstractShiroFilter {
    private ShiroFilterExceptionHandler exceptionHandler;
    private SecurityLogic securityLogic;

    public ShiroRootFilter(WebSecurityManager webSecurityManager, FilterChainResolver resolver) {
        super();
        if (webSecurityManager == null) {
            throw new IllegalArgumentException("WebSecurityManager property cannot be null.");
        }
        this.setSecurityManager(webSecurityManager);
        if (resolver != null) {
            this.setFilterChainResolver(resolver);
        }
    }


    @Override
    protected void doFilterInternal(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain chain)
            throws ServletException, IOException {
        long start = System.currentTimeMillis();
        Subject subject = null;
        try {
            ServletRequest request = this.prepareServletRequest(servletRequest, servletResponse, chain);
            ServletResponse response = this.prepareServletResponse(request, servletResponse, chain);
            EzSecurityContent.setRequest((HttpServletRequest) request);
            EzSecurityContent.setResponse((HttpServletResponse) response);
            subject = this.createSubject(request, response);
            Subject finalSubject = subject;
            subject.execute((Callable<Void>) () -> {
                boolean invokeFilter = true;
                ShiroRootFilter.this.updateSessionLastAccessTime(request, response);
                if (this.securityLogic != null) {
                    invokeFilter = this.securityLogic.logic(request, response, finalSubject);
                }
                if (invokeFilter) {
                    ShiroRootFilter.this.executeChain(request, response, chain);
                }
                return null;
            });
        } catch (Throwable ex) {
            Throwable e = ex;
            if (EzSecurityContent.getInvokeLogin()) {
                EzSecurityContent.getCurrentClient().onUnauthorized(servletRequest, servletResponse);
            } else {
                if (this.exceptionHandler != null) {
                    if (EzSecurityContent.getException() != null) {
                        e = EzSecurityContent.getException();
                    }
                    this.exceptionHandler.onException(servletRequest, servletResponse, chain, e);
                } else {
                    throw new ServletException(e.getMessage(), e);
                }
            }
        } finally {
            if (EzSecurityContent.getCurrentClient() != null && !EzSecurityContent.getCurrentClient().lazyAuth()) {
                if (subject != null && subject.isAuthenticated()) {
                    log.info("{}认证未开启惰性认证, 注销当前会话", EzSecurityContent.getCurrentClient().getAuthType());
                    subject.logout();
                }
            }
            EzSecurityContent.clean();
            long end = System.currentTimeMillis();
            log.info("请求接口:{},耗时:{}ms", ((HttpServletRequest) servletRequest).getRequestURI(), (end - start));
        }
    }
}
