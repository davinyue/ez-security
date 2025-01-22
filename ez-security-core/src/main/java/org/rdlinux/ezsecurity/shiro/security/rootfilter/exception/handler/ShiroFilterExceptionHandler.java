package org.rdlinux.ezsecurity.shiro.security.rootfilter.exception.handler;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import java.io.IOException;

@FunctionalInterface
public interface ShiroFilterExceptionHandler {
    void onException(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain chain,
                     Throwable exception) throws ServletException, IOException;
}
