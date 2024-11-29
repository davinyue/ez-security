package org.rdlinux.ezsecurity.constant;

public class AuthConstant {
    /**
     * 认证key
     */
    public static final String TOKEN_KEY = "token";
    /**
     * 默认用户认证类型
     */
    public static final String USER_AUTH_TYPE = "EC_JWT_USER";
    /**
     * 默认用户oauth2认证类型
     */
    public static final String USER_OAUTH2_AUTH_TYPE = "EZ_OAUTH2_USER";
    /**
     * 默认用户认证参数
     */
    public static final String USER_AUTH_TOKEN_NAME = "x-auth-token";
    /**
     * 应用程序默认认证类型
     */
    public static final String APPLICATION_AUTH_TYPE = "EC_JWT_APPLICATION";
    /**
     * 默认应用程序认证参数
     */
    public static final String APPLICATION_AUTH_TOKEN_NAME = "x-auth-access-token";
    /**
     * 默认认证拦截器名称
     */
    public static final String DEFAULT_AUTHC_FILTER_NAME = "authc";
    /**
     * 默认角色拦截器名称
     */
    public static final String DEFAULT_ROLE_FILTER_NAME = "roles";
    /**
     * 默认权限拦截器名称
     */
    public static final String DEFAULT_PERMISSION_FILTER_NAME = "perms";
    /**
     * 默认跨域拦截器名称
     */
    public static final String DEFAULT_ORIGIN_FILTER_NAME = "origin";
    /**
     * shiro session cookie name
     */
    public static final String SESSION_ID_COOKIE_NAME = "shrio-sesssion-id";
    /**
     * 认证类型参数
     */
    public static final String AUTH_TYPE_PARAM = "authType";
    /**
     * 请求地址参数
     */
    public static final String REQUEST_URL_PARAM = "requestUrl";
    /**
     * 用户角色
     */
    public static final String USER_ROLE_CODE = "user";
    /**
     * 应用程序角色
     */
    public static final String APPLICATION_ROLE_CODE = "application";
}
