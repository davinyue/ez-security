package org.rdlinux.ezsecurity.shiro.security.client;

import lombok.Getter;
import lombok.Setter;
import org.apache.shiro.util.Assert;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;

import javax.servlet.ServletRequest;
import java.util.ArrayList;
import java.util.List;

@Getter
@Setter
public class ClientHolder {
    /**
     * clients
     */
    private List<AuthClient> authClients = new ArrayList<>();
    /**
     * 默认client
     */
    private AuthClient defaultAuthClient;

    public ClientHolder(AuthClient defaultAuthClient) {
        this(defaultAuthClient, null);
    }

    public ClientHolder(AuthClient defaultAuthClient, List<AuthClient> authClients) {
        Assert.notNull(defaultAuthClient, "defaultAuthClient can not be null");
        this.addAuthClients(authClients);
        this.defaultAuthClient = defaultAuthClient;
    }

    public void addAuthClients(List<AuthClient> authClients) {
        if (authClients != null) {
            for (AuthClient client : authClients) {
                if (client != null) {
                    client.init();
                    this.authClients.add(client);
                }
            }
        }
    }

    public void addAuthClient(AuthClient authClient) {
        if (authClient != null) {
            authClient.init();
            this.authClients.add(authClient);
        }
    }

    public AuthClient find(ServletRequest request) {
        AuthClient thAuthClient = EzSecurityContent.getCurrentClient();
        if (thAuthClient != null) {
            return thAuthClient;
        }
        AuthClient ret = null;
        for (AuthClient authClient : this.authClients) {
            if (authClient.isSupportByName(request)) {
                ret = authClient;
                break;
            }
        }
        if (ret == null && this.defaultAuthClient.isSupportByToken(request)) {
            ret = this.defaultAuthClient;
        }
        if (ret == null) {
            for (AuthClient authClient : this.authClients) {
                if (authClient.isSupportByToken(request)) {
                    ret = authClient;
                    break;
                }
            }
        }
        if (ret == null) {
            ret = this.defaultAuthClient;
        }
        EzSecurityContent.setCurrentClient(ret);
        return ret;
    }
}
