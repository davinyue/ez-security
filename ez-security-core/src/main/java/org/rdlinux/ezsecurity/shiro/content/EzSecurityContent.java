package org.rdlinux.ezsecurity.shiro.content;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.rdlinux.ezsecurity.ResponseRetConvert;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;

/**
 * 安全上下文
 */
public class EzSecurityContent {
    /**
     * 当前执行认证得client
     */
    private final static ThreadLocal<AuthClient> clientThreadLocal = new ThreadLocal<>();
    /**
     * 当前是否需要执行登录
     */
    private final static ThreadLocal<Boolean> invokeLogin = new ThreadLocal<>();
    /**
     * 当前请求request
     */
    private final static ThreadLocal<HttpServletRequest> requestThreadLocal = new ThreadLocal<>();
    /**
     * 当前请求response
     */
    private final static ThreadLocal<HttpServletResponse> responseThreadLocal = new ThreadLocal<>();
    /**
     * 当前请求异常信息
     */
    private final static ThreadLocal<Throwable> exceptionThreadLocal = new ThreadLocal<>();
    /**
     * 异常常量持有器
     */
    private static ErrorConstantHolder errorConstantHolder = new ErrorConstantHolder() {
    };
    /**
     * 返回结果转换
     */
    private static ResponseRetConvert responseRetConvert = new ResponseRetConvert() {
    };

    /**
     * 获取异常常量持有器
     */
    public static ErrorConstantHolder getErrorConstantHolder() {
        return errorConstantHolder;
    }

    /**
     * 设置异常常量持有器
     */
    public static void setErrorConstantHolder(ErrorConstantHolder errorConstantHolder) {
        EzSecurityContent.errorConstantHolder = errorConstantHolder;
    }

    /**
     * 获取当前认证client
     */
    public static AuthClient getCurrentClient() {
        return clientThreadLocal.get();
    }

    /**
     * 设置当前认证client
     */
    public static void setCurrentClient(AuthClient client) {
        clientThreadLocal.set(client);
    }

    /**
     * 清理上下文
     */
    public static void clean() {
        clientThreadLocal.remove();
        invokeLogin.remove();
        requestThreadLocal.remove();
        responseThreadLocal.remove();
        exceptionThreadLocal.remove();
    }

    /**
     * 设置当前请求需要登录
     */
    public static void needLogin() {
        invokeLogin.set(true);
    }

    /**
     * 获取当前请求是否需要登录
     */
    public static boolean getInvokeLogin() {
        Boolean ret = invokeLogin.get();
        return ret != null && ret;
    }

    /**
     * 获取当前请求request
     */
    public static HttpServletRequest getRequest() {
        return requestThreadLocal.get();
    }

    /**
     * 设置当前请求request
     */
    public static void setRequest(HttpServletRequest request) {
        requestThreadLocal.set(request);
    }

    /**
     * 获取当前请求response
     */
    public static HttpServletResponse getResponse() {
        return responseThreadLocal.get();
    }

    /**
     * 设置当前请求response
     */
    public static void setResponse(HttpServletResponse response) {
        responseThreadLocal.set(response);
    }

    /**
     * 获取当前请求异常信息
     */
    public static Throwable getException() {
        return exceptionThreadLocal.get();
    }

    /**
     * 设置当前请求异常信息
     */
    public static void setException(Throwable exception) {
        exceptionThreadLocal.set(exception);
    }

    /**
     * 获取当前请求异常信息
     */
    public static ResponseRetConvert getResponseRetConvert() {
        return EzSecurityContent.responseRetConvert;
    }

    /**
     * 设置当前请求异常信息
     */
    public static void setResponseRetConvert(ResponseRetConvert responseRetConvert) {
        EzSecurityContent.responseRetConvert = responseRetConvert;
    }
}
