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
public class HeaderClient extends NormalBaseClient {
    private String headerName;

    public HeaderClient(String name, String headerName, ProfileCreator profileCreator) {
        this.setName(name);
        this.headerName = headerName;
        this.setCredentialsExtractor(new HeaderCredentialsExtractor(this.headerName));
        this.setProfileCreator(profileCreator);
    }

    @Override
    public void init() {
        super.init();
        Assert.notNull(this.getAuthType(), "name can not be null");
        Assert.notNull(this.headerName, "headerName can not be null");
    }
}
