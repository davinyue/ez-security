package org.rdlinux.ezsecurity.oauth2.profile.extractor.impl;

import com.fasterxml.jackson.core.type.TypeReference;
import org.apache.http.HttpEntity;
import org.apache.http.HttpResponse;
import org.apache.http.util.EntityUtils;
import org.rdlinux.ezsecurity.oauth2.exception.OAuthException;
import org.rdlinux.ezsecurity.oauth2.profile.extractor.OAuth2ProfileExtractor;
import org.rdlinux.ezsecurity.oauth2.profile.impl.DefaultOauthResource;
import org.rdlinux.luava.json.JacksonUtils;

import java.io.IOException;
import java.util.Map;

public class DefaultOAuth2ProfileExtractor implements OAuth2ProfileExtractor<DefaultOauthResource> {
    protected DefaultOauthResource applicationJsonExtract(String body) {
        DefaultOauthResource profile = new DefaultOauthResource();
        profile.setAttributes(JacksonUtils.conversion(body, new TypeReference<Map<String, Object>>() {
        }));
        return profile;
    }

    @Override
    public DefaultOauthResource extract(HttpResponse response) {
        HttpEntity entity = response.getEntity();
        try {
            if (response.getStatusLine().getStatusCode() != 200) {
                throw new OAuthException("Response code is not 200 but '" + response.getStatusLine().getStatusCode() + '\'');
            }
            String body = EntityUtils.toString(entity);
            if (body.isEmpty()) {
                throw new OAuthException("Response body is incorrect. Can't extract data from an empty string");
            }
            return this.applicationJsonExtract(body);
        } catch (IOException e) {
            throw new RuntimeException(e);
        } finally {
            try {
                EntityUtils.consume(entity);
            } catch (IOException ignored) {
            }
        }
    }
}
