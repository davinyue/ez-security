package org.rdlinux.ezsecurity.shiro.content;

public class SecurityExceptionContent {
    private final static ThreadLocal<Exception> exceptionThreadLocal = new ThreadLocal<>();

    public static Exception getException() {
        return exceptionThreadLocal.get();
    }

    public static void setException(Exception exception) {
        exceptionThreadLocal.set(exception);
    }

    public static void removeException() {
        exceptionThreadLocal.remove();
    }
}
