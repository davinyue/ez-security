package org.rdlinux.ezsecurity.shiro.security.session;

import lombok.Getter;
import lombok.Setter;
import org.apache.shiro.web.session.mgt.DefaultWebSessionManager;
import org.rdlinux.ezsecurity.shiro.security.client.AuthClient;
import org.rdlinux.ezsecurity.shiro.security.client.ClientHolder;

import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import java.io.Serializable;
import java.util.List;

@Getter
@Setter
public class SecurityWebSessionManager extends DefaultWebSessionManager {
    private SessionKeyStore sessionKeyStore;
    private List<AuthClient> clients;
    /**
     * client 持有对象
     */
    private ClientHolder clientHolder;
    /**
     * 是否启用session
     */
    private boolean enableSession = true;

    public SecurityWebSessionManager(SessionKeyStore sessionKeyStore, ClientHolder clientHolder) {
        this.sessionKeyStore = sessionKeyStore;
        this.clientHolder = clientHolder;
    }


    private String getSessionIdKey(ServletRequest request) {
        AuthClient client = this.clientHolder.find(request);
        return client == null ? null : client.getSessionIdKey(request);
    }

    /**
     * 获取当前请求的会话ID
     *
     * @param request  请求
     * @param response 响应
     * @return 会话ID
     */
    @Override
    protected Serializable getSessionId(ServletRequest request, ServletResponse response) {
        if (!this.enableSession) {
            return null;
        }
        Serializable sessionId = null;
        if (this.sessionKeyStore != null) {
            String sessionIdKey = this.getSessionIdKey(request);
            if (sessionIdKey != null) {
                sessionId = this.sessionKeyStore.getSessionIdByKey(sessionIdKey);
            }
        }
        if (sessionId == null) {
            AuthClient client = this.clientHolder.find(request);
            if (client.enableCookieSessionId()) {
                sessionId = super.getSessionId(request, response);
            }
        }
        return sessionId;
    }
}
