package org.rdlinux.ezsecurity.shiro.security.client.impl.eaoauth2;

import com.fasterxml.jackson.core.type.TypeReference;
import org.apache.http.HttpEntity;
import org.apache.http.HttpResponse;
import org.apache.http.util.EntityUtils;
import org.rdlinux.Ret;
import org.rdlinux.ezsecurity.oauth2.exception.OAuthException;
import org.rdlinux.ezsecurity.oauth2.profile.extractor.OAuth2ProfileExtractor;
import org.rdlinux.luava.json.JacksonUtils;

import java.io.IOException;
import java.util.Map;

public class EzOAuth2ProfileExtractor implements OAuth2ProfileExtractor<EzOauth2Resource> {
    protected EzOauth2Resource applicationJsonExtract(String body) {
        EzOauth2Resource profile = new EzOauth2Resource();
        Ret<Map<String, Object>> ret = JacksonUtils.conversion(body, new TypeReference<Ret<Map<String, Object>>>() {
        });
        if (ret.getCode() != 0) {
            throw new OAuthException("Response body is incorrect. Can't extract data from " + body);
        }
        Map<String, Object> attributes = ret.getData();
        profile.setAttributes(attributes);
        profile.setUserId((String) attributes.get(EzOauth2Resource.Fields.userId));
        profile.setUserToken((String) attributes.get(EzOauth2Resource.Fields.userToken));
        profile.setUserTokenExpiresIn(Long.parseLong(attributes.get(EzOauth2Resource.Fields.userTokenExpiresIn)
                .toString()));
        return profile;
    }

    @Override
    public EzOauth2Resource extract(HttpResponse response) {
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
