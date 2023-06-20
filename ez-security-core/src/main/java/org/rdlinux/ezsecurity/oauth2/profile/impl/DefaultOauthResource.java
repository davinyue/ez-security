package org.rdlinux.ezsecurity.oauth2.profile.impl;

import org.rdlinux.ezsecurity.oauth2.profile.OauthResource;

import java.util.HashMap;
import java.util.Map;

public class DefaultOauthResource implements OauthResource {
    private static final long serialVersionUID = -4059725212043196014L;
    private Map<String, Object> attributes = new HashMap<>();

    @Override
    public Map<String, Object> getAttributes() {
        return this.attributes;
    }

    public void setAttributes(Map<String, Object> attributes) {
        this.attributes = attributes;
    }
}
