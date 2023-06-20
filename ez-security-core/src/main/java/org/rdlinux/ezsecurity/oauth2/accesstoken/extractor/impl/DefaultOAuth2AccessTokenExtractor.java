package org.rdlinux.ezsecurity.oauth2.accesstoken.extractor.impl;

import org.apache.http.HttpEntity;
import org.apache.http.HttpResponse;
import org.apache.http.util.EntityUtils;
import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.accesstoken.extractor.OAuth2AccessTokenExtractor;
import org.rdlinux.ezsecurity.oauth2.exception.OAuthException;
import org.rdlinux.luava.json.JacksonUtils;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class DefaultOAuth2AccessTokenExtractor implements OAuth2AccessTokenExtractor {
    private static final Pattern ACCESS_TOKEN_REGEX_PATTERN = Pattern.compile("access_token=([^&]+)");
    private static final Pattern TOKEN_TYPE_REGEX_PATTERN = Pattern.compile("token_type=([^&]+)");
    private static final Pattern EXPIRES_IN_REGEX_PATTERN = Pattern.compile("expires_in=([^&]+)");
    private static final Pattern REFRESH_TOKEN_REGEX_PATTERN = Pattern.compile("refresh_token=([^&]+)");
    private static final Pattern SCOPE_REGEX_PATTERN = Pattern.compile("scope=([^&]+)");

    protected DefaultOAuth2AccessTokenExtractor() {
    }

    public static DefaultOAuth2AccessTokenExtractor instance() {
        return InstanceHolder.INSTANCE;
    }

    private static String extractParameter(String response, Pattern regexPattern, boolean required)
            throws OAuthException {
        final Matcher matcher = regexPattern.matcher(response);
        if (matcher.find()) {
            String value = null;
            try {
                value = URLDecoder.decode(matcher.group(1), "UTF-8");
            } catch (UnsupportedEncodingException e) {
                throw new RuntimeException(e);
            }
            return value;
        } else if (required) {
            throw new OAuthException("Response body is incorrect. Can't extract a '" + regexPattern.pattern()
                    + "' from this: '" + response + "'");
        } else {
            return null;
        }
    }

    public OAuth2AccessToken x_www_form_urlencoded_extract(String body) {
        final String accessToken = DefaultOAuth2AccessTokenExtractor.extractParameter(body, DefaultOAuth2AccessTokenExtractor.ACCESS_TOKEN_REGEX_PATTERN, true);
        final String tokenType = DefaultOAuth2AccessTokenExtractor.extractParameter(body, DefaultOAuth2AccessTokenExtractor.TOKEN_TYPE_REGEX_PATTERN, false);
        final String expiresInString = DefaultOAuth2AccessTokenExtractor.extractParameter(body, DefaultOAuth2AccessTokenExtractor.EXPIRES_IN_REGEX_PATTERN, false);
        Integer expiresIn;
        try {
            expiresIn = expiresInString == null ? null : Integer.valueOf(expiresInString);
        } catch (NumberFormatException nfe) {
            expiresIn = null;
        }
        final String refreshToken = DefaultOAuth2AccessTokenExtractor.extractParameter(body, DefaultOAuth2AccessTokenExtractor.REFRESH_TOKEN_REGEX_PATTERN, false);
        final String scope = DefaultOAuth2AccessTokenExtractor.extractParameter(body, DefaultOAuth2AccessTokenExtractor.SCOPE_REGEX_PATTERN, false);

        return new OAuth2AccessToken(accessToken, tokenType, expiresIn, refreshToken, scope);
    }

    public OAuth2AccessToken applicationJsonExtract(String body) {
        OAuth2AccessToken oAuth2AccessToken = JacksonUtils.snakeCaseConversion(body, OAuth2AccessToken.class);
        if (oAuth2AccessToken.getAccessToken() == null || oAuth2AccessToken.getAccessToken().isEmpty()) {
            throw new OAuthException("Response body is incorrect. Can't extract a 'access_token' from this: '" + body + "'");
        }
        return oAuth2AccessToken;
    }

    @Override
    public OAuth2AccessToken extract(HttpResponse response) throws RuntimeException {
        HttpEntity entity = response.getEntity();
        try {
            if (response.getStatusLine().getStatusCode() != 200) {
                throw new OAuthException("Response code is not 200 but '" + response.getStatusLine().getStatusCode() + '\'');
            }
            final String body = EntityUtils.toString(entity);
            if (body.isEmpty()) {
                throw new OAuthException("Response body is incorrect. Can't extract a token from an empty string");
            }
            String contentType = response.getFirstHeader("Content-Type").getValue();
            if (contentType != null && contentType.toLowerCase().contains("application/x-www-form-urlencoded")) {
                return this.x_www_form_urlencoded_extract(body);
            } else {
                return this.applicationJsonExtract(body);
            }
        } catch (IOException e) {
            throw new RuntimeException(e);
        } finally {
            try {
                EntityUtils.consume(entity);
            } catch (Exception ignored) {
            }
        }
    }

    private static class InstanceHolder {
        private static final DefaultOAuth2AccessTokenExtractor INSTANCE = new DefaultOAuth2AccessTokenExtractor();
    }
}
