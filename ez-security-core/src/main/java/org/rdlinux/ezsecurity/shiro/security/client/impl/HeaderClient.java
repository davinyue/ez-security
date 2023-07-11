package org.rdlinux.ezsecurity.shiro.security.client.impl;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.apache.shiro.util.Assert;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.impl.HeaderCredentialsExtractor;
import org.rdlinux.ezsecurity.shiro.security.profile.ProfileCreator;

@Getter
@Setter
@NoArgsConstructor
public class HeaderClient extends BaseClient {
    private String headerName;
    private String authUrl;

    public HeaderClient(String name, String headerName, ProfileCreator profileCreator, String authUrl) {
        this.setName(name);
        this.headerName = headerName;
        this.setCredentialsExtractor(new HeaderCredentialsExtractor(this.headerName));
        this.setProfileCreator(profileCreator);
        this.authUrl = authUrl;
    }

    @Override
    public void init() {
        super.init();
        Assert.notNull(this.getAuthType(), "name can not be null");
        Assert.notNull(this.headerName, "headerName can not be null");
    }
}
