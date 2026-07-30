package org.rdlinux.ezsecurity.oauth2.service.impl;

import lombok.Getter;
import lombok.Setter;
import org.apache.http.Header;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.message.BasicHeader;
import org.rdlinux.ezsecurity.oauth2.accesstoken.AccessTokenRequestScheme;
import org.rdlinux.ezsecurity.oauth2.accesstoken.OAuth2AccessToken;
import org.rdlinux.ezsecurity.oauth2.accesstoken.extractor.OAuth2AccessTokenExtractor;
import org.rdlinux.ezsecurity.oauth2.accesstoken.extractor.impl.DefaultOAuth2AccessTokenExtractor;
import org.rdlinux.ezsecurity.oauth2.constants.GrantTypeType;
import org.rdlinux.ezsecurity.oauth2.constants.OAuthConstants;
import org.rdlinux.ezsecurity.oauth2.profile.OauthResource;
import org.rdlinux.ezsecurity.oauth2.profile.ProfileRequestScheme;
import org.rdlinux.ezsecurity.oauth2.profile.extractor.OAuth2ProfileExtractor;
import org.rdlinux.ezsecurity.oauth2.profile.extractor.impl.DefaultOAuth2ProfileExtractor;
import org.rdlinux.ezsecurity.oauth2.service.Oauth2Service;
import org.rdlinux.luava.http.ConnectPool;
import org.rdlinux.luava.http.HttpRequestSpec;
import org.rdlinux.luava.http.HttpRequestUtils;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

@Getter
@Setter
public class DefaultOauth2Service implements Oauth2Service {
    protected HttpRequestUtils httpRequestUtils = new HttpRequestUtils(new ConnectPool()
            .setSingleMaxActive(100).setAllMaxActive(200));
    /**
     * key
     */
    private String clientId;
    /**
     * secret
     */
    private String clientSecret;
    /**
     * 域
     */
    private String scope;
    /**
     * 返回类型
     */
    private String responseType = "code";
    /**
     * 自定义标识
     */
    private String state;
    /**
     * 认证地址
     */
    private String authorizationBaseUrl;
    /**
     * access token换取地址
     */
    private String accessTokenEndpoint;
    /**
     * access toke换取请求方案
     */
    private AccessTokenRequestScheme accessTokenRequestScheme = AccessTokenRequestScheme.POST;
    /**
     * 资源换取请求方案
     */
    private ProfileRequestScheme profileRequestScheme = ProfileRequestScheme.HEAD;
    /**
     * 回调地址
     */
    private String redirectUri;
    /**
     * oauth2资源提取地址
     */
    private String resourceUrl;
    /**
     * 资源解析
     */
    private OAuth2ProfileExtractor<?> profileExtractor = new DefaultOAuth2ProfileExtractor();
    private OAuth2AccessTokenExtractor accessTokenExtractor = DefaultOAuth2AccessTokenExtractor.instance();

    /**
     * url添加参数
     */
    protected String urlAddParam(String authorizationBaseUrl, Map<String, String> params) {
        if (params != null && !params.isEmpty()) {
            StringBuilder authorizationBaseUrlBuilder = new StringBuilder(authorizationBaseUrl);
            Set<String> paramNames = params.keySet();
            for (String paramName : paramNames) {
                String value = params.get(paramName);
                if (value != null && !value.isEmpty()) {
                    try {
                        value = URLEncoder.encode(params.get(paramName), "utf-8");
                    } catch (UnsupportedEncodingException e) {
                        throw new RuntimeException(e);
                    }
                    if (authorizationBaseUrlBuilder.indexOf("?") != -1) {
                        authorizationBaseUrlBuilder.append("&").append(paramName).append("=").append(value);
                    } else {
                        authorizationBaseUrlBuilder.append("?").append(paramName).append("=").append(value);
                    }
                }
            }
            return authorizationBaseUrlBuilder.toString();
        } else {
            return authorizationBaseUrl;
        }
    }

    /**
     * 获取登陆地址url参数
     */
    protected Map<String, String> getAuthorizationBaseUrlParams(Map<String, String> customParam) {
        Map<String, String> params = new HashMap<>();
        params.put(OAuthConstants.CLIENT_ID, this.getClientId());
        params.put(OAuthConstants.REDIRECT_URI, this.getRedirectUri());
        params.put(OAuthConstants.SCOPE, this.getScope());
        params.put(OAuthConstants.RESPONSE_TYPE, this.getResponseType());
        params.put(OAuthConstants.STATE, this.getState());
        if (customParam != null && !customParam.isEmpty()) {
            params.putAll(customParam);
        }
        return params;
    }

    @Override
    public String getAuthorizationUrl() {
        return this.getAuthorizationUrl(new HashMap<>());
    }

    @Override
    public String getAuthorizationUrl(Map<String, String> customParam) {
        return this.urlAddParam(this.getAuthorizationBaseUrl(), this.getAuthorizationBaseUrlParams(customParam));
    }

    @Override
    public String getGrantType() {
        return GrantTypeType.AUTHORIZATION_CODE;
    }

    @Override
    public String getAccessTokenEndpoint() {
        return this.accessTokenEndpoint;
    }

    /**
     * 发送access token获取请求
     */
    protected CloseableHttpResponse sendAccessTokenRequest(String method, String url, Map<String, Object> urlParam,
                                                           Map<String, Object> bodyParam, boolean useFormData,
                                                           Header... headers) {
        return this.sendProfileRequest(method, url, urlParam, bodyParam, useFormData, headers);
    }

    @Override
    public OAuth2AccessToken getAccessToken(String code) {
        if (code == null || code.isEmpty()) {
            throw new IllegalArgumentException("code can not be null");
        }
        Map<String, Object> params = new HashMap<>();
        params.put(OAuthConstants.CLIENT_ID, this.getClientId());
        params.put(OAuthConstants.CLIENT_SECRET, this.getClientSecret());
        params.put(OAuthConstants.CODE, code);
        params.put(OAuthConstants.REDIRECT_URI, this.getRedirectUri());
        params.put(OAuthConstants.RESPONSE_TYPE, this.getResponseType());
        params.put(OAuthConstants.GRANT_TYPE, this.getGrantType());
        params.put(OAuthConstants.SCOPE, this.getScope());
        Map<String, Object> bodyParam = null;
        Map<String, Object> urlParam = null;
        if (this.getAccessTokenRequestScheme().isRequiresBody()) {
            bodyParam = params;
        } else {
            urlParam = params;
        }
        CloseableHttpResponse response = this.sendAccessTokenRequest(this.getAccessTokenRequestScheme().getMethod(),
                this.getAccessTokenEndpoint(), urlParam, bodyParam, this.getAccessTokenRequestScheme().isUseFormData());
        return this.getAccessTokenExtractor().extract(response);
    }

    @Override
    public String getResourceUrl() {
        return this.resourceUrl;
    }

    /**
     * 发送获取资源请求
     */
    protected CloseableHttpResponse sendProfileRequest(String method, String url, Map<String, Object> urlParam,
                                                       Map<String, Object> bodyParam, boolean useFormData,
                                                       Header... headers) {
        HttpRequestSpec.Builder builder = HttpRequestSpec.builder(method, url).query(urlParam);
        if (bodyParam != null) {
            if (useFormData) {
                builder.formBody(bodyParam);
            } else {
                builder.jsonBody(bodyParam);
            }
        }
        builder.headers(headers);
        return this.httpRequestUtils.execute(builder.build());
    }

    @Override
    public OauthResource getOauthResource(OAuth2AccessToken accessToken) {
        CloseableHttpResponse response;
        Map<String, Object> urlParam = null;
        Header header = null;
        if (this.getProfileRequestScheme().isInHeader()) {
            header = new BasicHeader(this.getProfileRequestScheme().getParamName(), "Bearer " +
                    accessToken.getAccessToken());
        } else {
            urlParam = new HashMap<>();
            urlParam.put(this.getProfileRequestScheme().getParamName(), accessToken.getAccessToken());
        }
        response = this.sendProfileRequest("GET", this.getResourceUrl(), urlParam, null,
                false, header);
        return this.profileExtractor.extract(response);
    }
}
