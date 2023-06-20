package org.rdlinux.ezsecurity.shiro.security.client.impl;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.apache.shiro.util.Assert;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.impl.CookieCredentialsExtractor;
import org.rdlinux.ezsecurity.shiro.security.profile.ProfileCreator;

import javax.servlet.ServletRequest;

@Getter
@Setter
@NoArgsConstructor
public class CookieClient extends BaseClient {
    private String cookieName;
    private String authUrl;

    public CookieClient(String name, String cookieName, ProfileCreator profileCreator, String authUrl) {
        this.setName(name);
        this.cookieName = cookieName;
        this.setCredentialsExtractor(new CookieCredentialsExtractor(this.cookieName));
        this.setProfileCreator(profileCreator);
        this.authUrl = authUrl;
    }

    @Override
    public boolean isSupport(ServletRequest request) {
        boolean clientNameInUrl = super.isSupport(request);
        if (clientNameInUrl) {
            return true;
        } else {
            return this.getCredentialsExtractor().extract(request) != null;
        }
    }

    @Override
    public void init() {
        super.init();
        Assert.notNull(this.getAuthType(), "name can not be null");
        Assert.notNull(this.cookieName, "cookieName can not be null");
    }
}
