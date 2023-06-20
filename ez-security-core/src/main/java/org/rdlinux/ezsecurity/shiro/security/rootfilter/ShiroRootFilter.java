package org.rdlinux.ezsecurity.shiro.security.rootfilter;

import lombok.Getter;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.web.filter.mgt.FilterChainResolver;
import org.apache.shiro.web.mgt.WebSecurityManager;
import org.apache.shiro.web.servlet.AbstractShiroFilter;
import org.rdlinux.ezsecurity.shiro.content.ClientContent;
import org.rdlinux.ezsecurity.shiro.content.SecurityExceptionContent;
import org.rdlinux.ezsecurity.shiro.content.ServletContent;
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

@Slf4j
public class ShiroRootFilter extends AbstractShiroFilter {
    @Getter
    @Setter
    private ShiroFilterExceptionHandler exceptionHandler;
    @Getter
    @Setter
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
        ServletContent.setRequest((HttpServletRequest) servletRequest);
        ServletContent.setResponse((HttpServletResponse) servletResponse);
        try {
            ServletRequest request = this.prepareServletRequest(servletRequest, servletResponse, chain);
            ServletResponse response = this.prepareServletResponse(request, servletResponse, chain);
            Subject subject = this.createSubject(request, response);
            subject.execute((Callable<Void>) () -> {
                boolean invokeFilter = true;
                ShiroRootFilter.this.updateSessionLastAccessTime(request, response);
                if (this.securityLogic != null) {
                    invokeFilter = this.securityLogic.logic(request, response, subject);
                }
                if (invokeFilter) {
                    ShiroRootFilter.this.executeChain(request, response, chain);
                }
                return null;
            });
        } catch (Exception ex) {
            if (ClientContent.getInvokeLogin()) {
                ClientContent.getCurrentClient().onUnauthorized(servletRequest, servletResponse);
            } else {
                if (this.exceptionHandler != null) {
                    if (SecurityExceptionContent.getException() != null) {
                        ex = SecurityExceptionContent.getException();
                    }
                    this.exceptionHandler.onException(servletRequest, servletResponse, chain, ex);
                } else {
                    throw new ServletException(ex.getMessage(), ex);
                }
            }
        } finally {
            ServletContent.removeRequest();
            ServletContent.removeResponse();
            SecurityExceptionContent.removeException();
            ClientContent.clean();
        }
    }


}
