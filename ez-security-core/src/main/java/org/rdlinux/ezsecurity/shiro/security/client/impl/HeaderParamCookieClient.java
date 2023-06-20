package org.rdlinux.ezsecurity.shiro.security.client.impl;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.apache.shiro.util.Assert;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.impl.HeaderParamCookieCredentialsExtractor;
import org.rdlinux.ezsecurity.shiro.security.profile.ProfileCreator;

import javax.servlet.ServletRequest;

@Getter
@Setter
@NoArgsConstructor
public class HeaderParamCookieClient extends BaseClient {
    private String headerName;
    private String paramName;
    private String cookieName;

    public HeaderParamCookieClient(String name, String headerName, String paramName, String cookieName,
                                   ProfileCreator profileCreator) {
        this.setName(name);
        this.headerName = headerName;
        this.paramName = paramName;
        this.cookieName = cookieName;
        this.setCredentialsExtractor(new HeaderParamCookieCredentialsExtractor(this.headerName, this.paramName, this.cookieName));
        this.setProfileCreator(profileCreator);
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
        Assert.isTrue(!(this.headerName == null && this.paramName == null && this.cookieName == null),
                "headerName, paramName, cookieName can't all be null");
    }
}
