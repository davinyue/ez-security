package org.rdlinux.ezsecurity.shiro.security.rootfilter.exception.handler.impl;

import lombok.extern.slf4j.Slf4j;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.Ret;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.security.rootfilter.exception.handler.ShiroFilterExceptionHandler;
import org.rdlinux.luava.servlet.HttpServletUtils;
import org.slf4j.MDC;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.util.Enumeration;

@Slf4j
public class DefaultShiroFilterExceptionHandler implements ShiroFilterExceptionHandler {
    @Override
    public void onException(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain chain,
                            Throwable exception) throws ServletException {
        String traceIdKye = "traceId";
        String traceId = MDC.get(traceIdKye);
        if (traceId == null) {
            traceIdKye = "X-B3-TraceId";
            traceId = MDC.get(traceIdKye);
        }
        if (log.isErrorEnabled()) {
            HttpServletRequest request = EzSecurityContent.getRequest();
            Enumeration<String> headerNames = request.getHeaderNames();
            log.error("请求:{}接口时出现异常, 请求方式:{}, 请求地址:{}, 异常信息{}", request.getRequestURI(),
                    request.getMethod(), request.getRequestURL(), exception.getMessage(), exception);
            while (headerNames.hasMoreElements()) {
                String headName = headerNames.nextElement();
                String headValue = request.getHeader(headName);
                log.info("异常时请求头:{},值:{}", headName, headValue);
            }
        }
        while (exception.getCause() != null) {
            exception = exception.getCause();
        }
        String message = exception.getMessage();
        if (message == null || message.isEmpty()) {
            message = "服务器发生错误," + exception.getClass().getSimpleName();
        }
        int errorCode = 500;
        if (exception instanceof ErrorCodeException) {
            errorCode = ((ErrorCodeException) exception).getErrorCode();
        }
        Ret<Object> fail = Ret.fail(errorCode, message);
        fail.setTraceId(traceId);
        HttpServletUtils.responseJson((HttpServletRequest) servletRequest, (HttpServletResponse) servletResponse,
                EzSecurityContent.getResponseRetConvert().convert(fail, (HttpServletRequest) servletRequest));
    }
}
