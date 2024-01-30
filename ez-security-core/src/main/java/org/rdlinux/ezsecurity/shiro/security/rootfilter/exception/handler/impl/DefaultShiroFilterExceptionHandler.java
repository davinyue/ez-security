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
import java.util.UUID;

@Slf4j
public class DefaultShiroFilterExceptionHandler implements ShiroFilterExceptionHandler {
    @Override
    public void onException(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain chain,
                            Exception exception) throws ServletException {
        String traceIdKye = "X-B3-TraceId";
        String traceId = MDC.get(traceIdKye);
        if (traceId == null) {
            traceId = UUID.randomUUID().toString().replace("-", "").substring(4, 28);
            MDC.put(traceIdKye, traceId);
        }
        if (DefaultShiroFilterExceptionHandler.log.isErrorEnabled()) {
            DefaultShiroFilterExceptionHandler.log.error("异常信息", exception);
        }
        while (exception.getCause() != null) {
            exception = (Exception) exception.getCause();
        }
        String message = exception.getMessage();
        if (message == null || message.isEmpty()) {
            message = "服务器发生错误," + exception.getClass().getSimpleName();
        }
        if (HttpServletUtils.isAjax((HttpServletRequest) servletRequest)) {
            int errorCode = 500;
            if (exception instanceof ErrorCodeException) {
                errorCode = ((ErrorCodeException) exception).getErrorCode();
            }
            Ret<Object> fail = Ret.fail(errorCode, message);
            fail.setTraceId(traceId);
            HttpServletUtils.responseJson((HttpServletRequest) servletRequest, (HttpServletResponse) servletResponse,
                    EzSecurityContent.getResponseRetConvert().convert(fail,
                            (HttpServletRequest) servletRequest));
        } else {
            throw new ServletException(exception.getMessage(), exception);
        }
    }
}
