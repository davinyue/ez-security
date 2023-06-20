package org.rdlinux.ezsecurity.shiro.content;

import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;

public class ClientContent {
    private final static ThreadLocal<AuthClient> clientThreadLocal = new ThreadLocal<>();
    private final static ThreadLocal<Boolean> invokeLogin = new ThreadLocal<>();

    public static AuthClient getCurrentClient() {
        return clientThreadLocal.get();
    }

    public static void setCurrentClient(AuthClient client) {
        clientThreadLocal.set(client);
    }

    public static void clean() {
        clientThreadLocal.remove();
        invokeLogin.remove();
    }

    public static void needLogin() {
        invokeLogin.set(true);
    }

    public static boolean getInvokeLogin() {
        Boolean ret = invokeLogin.get();
        return ret == null ? false : ret;
    }
}
