package org.rdlinux.ezsecurity.shiro.security.client.impl;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.apache.shiro.util.Assert;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.impl.ParamCredentialsExtractor;
import org.rdlinux.ezsecurity.shiro.security.profile.ProfileCreator;

@Getter
@Setter
@NoArgsConstructor
public class ParamClient extends BaseClient {
    private String paramName;
    private String authUrl;

    public ParamClient(String name, String paramName, ProfileCreator profileCreator, String authUrl) {
        this.setName(name);
        this.paramName = paramName;
        this.setCredentialsExtractor(new ParamCredentialsExtractor(this.paramName));
        this.setProfileCreator(profileCreator);
        this.authUrl = authUrl;
    }

    @Override
    public void init() {
        super.init();
        Assert.notNull(this.getAuthType(), "name can not be null");
        Assert.notNull(this.paramName, "paramName can not be null");
    }
}
