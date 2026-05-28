package org.rdlinux.ezsecurity.shiro.security.client.impl;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.rdlinux.ezsecurity.shiro.security.credentials.extractor.CredentialsExtractor;
import org.rdlinux.ezsecurity.shiro.security.profile.ProfileCreator;

import javax.servlet.ServletRequest;
import javax.servlet.http.HttpServletRequest;
import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;

/**
 * 普通认证客户端基类
 */
@Getter
@Setter
@NoArgsConstructor
public abstract class NormalBaseClient extends BaseClient {
    /**
     * 请求地址参数名称
     */
    private static final String REQUEST_URL_PARAM = "reqUrl";
    /**
     * 认证地址
     */
    protected String authUrl;

    /**
     * 构造函数
     *
     * @param credentialsExtractor 认证凭证提取器
     * @param profileCreator       用户属性创建器
     */
    public NormalBaseClient(CredentialsExtractor credentialsExtractor, ProfileCreator profileCreator) {
        super(credentialsExtractor, profileCreator);
    }

    /**
     * 获取认证地址
     *
     * @param request 请求对象
     * @return 认证地址
     */
    @Override
    public String getAuthUrl(ServletRequest request) {
        if (this.authUrl == null || !(request instanceof HttpServletRequest)) {
            return this.authUrl;
        }
        String requestUrl = this.getRequestUrl((HttpServletRequest) request);
        if (this.getUrlWithoutParams(requestUrl).equals(this.getUrlWithoutParams(this.authUrl))) {
            return this.authUrl;
        }
        String encodedRequestUrl = this.encode(requestUrl);
        return this.authUrl + this.getParamSeparator(this.authUrl) + REQUEST_URL_PARAM + "=" + encodedRequestUrl;
    }

    /**
     * 获取当前请求地址
     *
     * @param request 请求对象
     * @return 当前请求地址
     */
    private String getRequestUrl(HttpServletRequest request) {
        String requestUrl = request.getRequestURI();
        String queryString = request.getQueryString();
        if (queryString != null && !queryString.isEmpty()) {
            requestUrl = requestUrl + "?" + queryString;
        }
        return requestUrl;
    }

    /**
     * 获取参数拼接分隔符
     *
     * @param url URL
     * @return 参数拼接分隔符
     */
    private String getParamSeparator(String url) {
        if (url.endsWith("?") || url.endsWith("&")) {
            return "";
        }
        if (url.contains("?")) {
            return "&";
        }
        return "?";
    }

    /**
     * 获取不带参数的URL
     *
     * @param url URL
     * @return 不带参数的URL
     */
    private String getUrlWithoutParams(String url) {
        int paramIndex = url.indexOf("?");
        if (paramIndex == -1) {
            return url;
        }
        return url.substring(0, paramIndex);
    }

    /**
     * URL编码
     *
     * @param value 待编码值
     * @return 编码后值
     */
    private String encode(String value) {
        try {
            return URLEncoder.encode(value, "utf-8");
        } catch (UnsupportedEncodingException e) {
            throw new RuntimeException(e);
        }
    }
}
