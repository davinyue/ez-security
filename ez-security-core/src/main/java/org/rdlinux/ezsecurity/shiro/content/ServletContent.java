package org.rdlinux.ezsecurity.shiro.content;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ServletContent {
    private final static ThreadLocal<HttpServletRequest> requestThreadLocal = new ThreadLocal<>();
    private final static ThreadLocal<HttpServletResponse> responseThreadLocal = new ThreadLocal<>();

    public static HttpServletRequest getRequest() {
        return requestThreadLocal.get();
    }

    public static void setRequest(HttpServletRequest request) {
        requestThreadLocal.set(request);
    }

    public static HttpServletResponse getResponse() {
        return responseThreadLocal.get();
    }

    public static void setResponse(HttpServletResponse response) {
        responseThreadLocal.set(response);
    }

    public static void removeRequest() {
        requestThreadLocal.remove();
    }

    public static void removeResponse() {
        responseThreadLocal.remove();
    }
}
