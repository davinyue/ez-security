package org.rdlinux.ezsecurity.shiro.security.filter.urlp;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.collections.CollectionUtils;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.web.servlet.AdviceFilter;
import org.rdlinux.ErrorCodeException;
import org.rdlinux.ezsecurity.shiro.content.EzSecurityContent;
import org.rdlinux.ezsecurity.shiro.holder.ErrorConstantHolder;
import org.rdlinux.ezsecurity.shiro.utils.SubjectUtils;

import javax.annotation.PreDestroy;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * URL权限拦截器 (仿Nginx匹配规则)
 */
@Slf4j
public class UrlPermissionFilter extends AdviceFilter {
    /**
     * URL 权限过滤器在 Shiro 过滤链中的名称
     */
    public static final String NAME = "urlPermissionFilter";
    /**
     * 过滤链中用于跳过 URL 权限过滤器的配置指令名称
     */
    public static final String EXCLUDE_DIRECTIVE = "noUrlp";

    private final PathPermissionProvider pathPermissionProvider;
    /**
     * 缓存的路径匹配器 (包含预处理的规则)
     */
    private volatile NginxPathMatcher nginxPathMatcher;
    /**
     * 缓存的排除路径匹配器 (包含预处理的规则)
     */
    private volatile NginxPathMatcher excludePathMatcher;
    /**
     * 匹配结果缓存 URI -> Def
     */
    private final Cache<String, PathPermissionDef> matchCache = Caffeine.newBuilder()
            .initialCapacity(64)
            .maximumSize(100000)
            .build();
    /**
     * 排除路径匹配结果缓存 URI -> 是否匹配
     */
    private final Cache<String, Boolean> excludeMatchCache = Caffeine.newBuilder()
            .initialCapacity(64)
            .maximumSize(100000)
            .build();
    /**
     * 空对象Sentinel, 用于缓存未匹配的结果
     */
    private static final PathPermissionDef NULL_DEF = new PathPermissionDef();

    /**
     * 当前路由版本号
     */
    private volatile String currentVersion = UUID.randomUUID().toString();

    private Timer timer;

    private volatile boolean initialized = false;

    /**
     * 构造函数
     *
     * @param pathPermissionProvider 路径权限提供者
     */
    public UrlPermissionFilter(PathPermissionProvider pathPermissionProvider) {
        if (pathPermissionProvider == null) {
            throw new IllegalArgumentException("pathPermissionProvider can not be null");
        }
        this.pathPermissionProvider = pathPermissionProvider;
    }

    /**
     * 设置本地排除路径
     *
     * @param excludePaths 排除路径列表
     */
    public void setExcludePaths(List<String> excludePaths) {
        this.excludePathMatcher = new NginxPathMatcher(this.toPathPermissionDefs(excludePaths));
        this.excludeMatchCache.invalidateAll();
    }

    /**
     * 初始化URL权限规则和刷新任务
     */
    public synchronized void init() {
        if (this.initialized) {
            return;
        }
        // 立即执行一次
        this.refreshDefs();
        // 启动定时任务，每1分钟刷新一次配置
        this.startRefreshTimer();
        this.initialized = true;
    }

    /**
     * 启动刷新任务
     */
    private void startRefreshTimer() {
        if (this.timer != null) {
            return;
        }
        this.timer = new Timer("UrlPermissionRefreshTimer", true);
        this.timer.scheduleAtFixedRate(new TimerTask() {
            @Override
            public void run() {
                try {
                    UrlPermissionFilter.this.refreshDefs();
                } catch (RuntimeException e) {
                    UrlPermissionFilter.log.error("Failed to refresh UrlPermissionFilter rules", e);
                }
            }
        }, 60000, 60000);
    }

    @Override
    @PreDestroy
    public synchronized void destroy() {
        if (this.timer != null) {
            this.timer.cancel();
            this.timer = null;
        }
    }

    /**
     * 刷新权限定义缓存
     */
    synchronized void refreshDefs() {
        try {
            PathPermissionInfo pathInfo = this.pathPermissionProvider.getPathInfo();
            if (pathInfo == null) {
                throw new IllegalStateException("PathPermissionProvider returned null PathPermissionInfo");
            }
            // 版本一致，跳过更新
            if (pathInfo.getVersion() != null && pathInfo.getVersion().equals(this.currentVersion) &&
                    this.nginxPathMatcher != null) {
                return;
            }

            List<PathPermissionDef> newDefs = pathInfo.getDefs();
            if (CollectionUtils.isEmpty(newDefs)) {
                newDefs = new ArrayList<>();
            }

            // 重新构建匹配器
            this.nginxPathMatcher = new NginxPathMatcher(newDefs);

            // 配置变更后，清空匹配缓存
            this.matchCache.invalidateAll();

            // 更新本地版本号
            this.currentVersion = pathInfo.getVersion();

            log.debug("UrlPermissionFilter rules refreshed, version: {}, count: {}", this.currentVersion,
                    newDefs.size());
        } catch (Exception e) {
            if (this.nginxPathMatcher == null) {
                throw new IllegalStateException("Failed to initialize UrlPermissionFilter rules", e);
            }
            log.error("Failed to refresh UrlPermissionFilter rules, existing rules will continue to be used", e);
        }
    }

    @Override
    protected boolean preHandle(ServletRequest request, ServletResponse response) {
        if (!(request instanceof HttpServletRequest)) {
            return true;
        }
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        String requestUri = this.resolveRequestPath(httpRequest);

        if (this.isExcluded(requestUri)) {
            return true;
        }

        if (!this.initialized) {
            synchronized (this) {
                if (!this.initialized) {
                    this.init();
                }
            }
        }

        NginxPathMatcher matcher = this.nginxPathMatcher;
        if (matcher == null) {
            throw new IllegalStateException("UrlPermissionFilter rules are not initialized");
        }

        // 尝试从缓存获取匹配结果
        PathPermissionDef matchDef = this.matchCache.get(requestUri, uri -> {
            PathPermissionDef found = matcher.match(uri);
            return found == null ? NULL_DEF : found;
        });

        // 如果是NULL_DEF，说明没有匹配到规则
        if (matchDef == NULL_DEF) {
            return true;
        }

        // 需要登录校验
        if (matchDef != null && matchDef.isNeedLogin()) {
            Subject subject = SubjectUtils.getSessionSubject();
            if (!subject.isAuthenticated()) {
                ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
                throw new ErrorCodeException(errorConstantHolder.getUnAuthenticated(),
                        errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthenticated()));
            }

            // 权限校验
            Set<String> permissions = matchDef.getPermissions();
            if (permissions != null && !permissions.isEmpty()) {
                boolean hasPermission = false;
                for (String permission : permissions) {
                    if (subject.isPermitted(permission)) {
                        hasPermission = true;
                        break;
                    }
                }
                if (!hasPermission) {
                    ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
                    throw new ErrorCodeException(errorConstantHolder.getUnAuthorized(),
                            errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthorized()));
                }
            }
        }

        return true;
    }

    /**
     * 解析并规范化当前请求的应用内路径，剥离上下文路径、路径参数并拦截非法路径穿越
     *
     * @param httpRequest HTTP 请求对象
     * @return 规范化后的应用内请求路径
     */
    private String resolveRequestPath(HttpServletRequest httpRequest) {
        String rawUri = httpRequest.getRequestURI();
        if (rawUri == null || rawUri.isEmpty()) {
            return "";
        }
        String normalizedUri = this.normalizeRequestPath(rawUri);
        return this.stripContextPath(normalizedUri, httpRequest.getContextPath());
    }

    /**
     * 对原始 URI 执行安全规范化，直接拒绝含 {@code ..} 路径段、编码分隔符、反斜杠或空字符的请求
     *
     * @param rawUri 原始请求 URI
     * @return 规范化后的请求路径
     */
    private String normalizeRequestPath(String rawUri) {
        String lowerRawUri = rawUri.toLowerCase(Locale.ROOT);
        if (lowerRawUri.contains("%2f") || lowerRawUri.contains("%5c") || lowerRawUri.contains("%00")
                || rawUri.indexOf('\\') >= 0 || rawUri.indexOf('\0') >= 0) {
            throw this.unAuthorizedException();
        }
        String[] rawSegments = rawUri.split("/", -1);
        List<String> segments = new ArrayList<>();
        boolean hasTrailingSlash = false;
        for (int i = 0; i < rawSegments.length; i++) {
            String rawSegment = rawSegments[i];
            int semicolonIndex = rawSegment.indexOf(';');
            String cleanSegment = semicolonIndex >= 0 ? rawSegment.substring(0, semicolonIndex) : rawSegment;
            if (i == rawSegments.length - 1) {
                hasTrailingSlash = cleanSegment.isEmpty();
            }
            if (cleanSegment.isEmpty()) {
                continue;
            }
            String decodedSegment = this.decodePathSegment(cleanSegment);
            if (decodedSegment.indexOf('/') >= 0 || decodedSegment.indexOf('\\') >= 0
                    || decodedSegment.indexOf('\0') >= 0 || "..".equals(decodedSegment)) {
                throw this.unAuthorizedException();
            }
            if (".".equals(decodedSegment)) {
                continue;
            }
            segments.add(decodedSegment);
        }
        if (segments.isEmpty()) {
            return "/";
        }
        StringBuilder normalized = new StringBuilder();
        for (String segment : segments) {
            normalized.append('/').append(segment);
        }
        if (hasTrailingSlash) {
            normalized.append('/');
        }
        return normalized.toString();
    }

    /**
     * 按 RFC 3986 对单个路径段执行 UTF-8 百分比解码，保留 {@code +} 字面量
     *
     * @param segment 单个路径段
     * @return 解码后的路径段
     */
    private String decodePathSegment(String segment) {
        if (segment.indexOf('%') < 0) {
            return segment;
        }
        byte[] sourceBytes = segment.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream output = new ByteArrayOutputStream(sourceBytes.length);
        for (int i = 0; i < sourceBytes.length; i++) {
            byte current = sourceBytes[i];
            if (current == '%') {
                if (i + 2 >= sourceBytes.length) {
                    throw this.unAuthorizedException();
                }
                int high = Character.digit(sourceBytes[i + 1] & 0xFF, 16);
                int low = Character.digit(sourceBytes[i + 2] & 0xFF, 16);
                if (high < 0 || low < 0) {
                    throw this.unAuthorizedException();
                }
                output.write((high << 4) + low);
                i += 2;
            } else {
                output.write(current);
            }
        }
        return new String(output.toByteArray(), StandardCharsets.UTF_8);
    }

    /**
     * 剥离规范化路径中的上下文路径前缀，若路径越出上下文范围则拒绝访问
     *
     * @param normalizedUri 已规范化的完整请求路径
     * @param contextPath   应用上下文路径
     * @return 应用内相对请求路径
     */
    private String stripContextPath(String normalizedUri, String contextPath) {
        if (contextPath == null || contextPath.isEmpty() || "/".equals(contextPath)) {
            return normalizedUri;
        }
        String normalizedContextPath = this.normalizeRequestPath(contextPath);
        if ("/".equals(normalizedContextPath)) {
            return normalizedUri;
        }
        if (normalizedContextPath.endsWith("/")) {
            normalizedContextPath = normalizedContextPath.substring(0, normalizedContextPath.length() - 1);
        }
        if (normalizedUri.equals(normalizedContextPath)) {
            return "/";
        }
        if (normalizedUri.startsWith(normalizedContextPath + "/")) {
            return normalizedUri.substring(normalizedContextPath.length());
        }
        throw this.unAuthorizedException();
    }

    /**
     * 构造未授权错误异常
     *
     * @return 未授权异常对象
     */
    private ErrorCodeException unAuthorizedException() {
        ErrorConstantHolder errorConstantHolder = EzSecurityContent.getErrorConstantHolder();
        return new ErrorCodeException(errorConstantHolder.getUnAuthorized(),
                errorConstantHolder.getErrorMsg(errorConstantHolder.getUnAuthorized()));
    }

    /**
     * 判断请求路径是否命中本地排除规则
     *
     * @param requestUri 请求URI
     * @return 是否命中本地排除规则
     */
    private boolean isExcluded(String requestUri) {
        NginxPathMatcher excludeMatcher = this.excludePathMatcher;
        return excludeMatcher != null && Boolean.TRUE.equals(this.excludeMatchCache.get(requestUri,
                uri -> excludeMatcher.match(uri) != null));
    }

    /**
     * 转换本地排除路径定义
     *
     * @param paths 路径列表
     * @return 路径权限定义列表
     */
    private List<PathPermissionDef> toPathPermissionDefs(List<String> paths) {
        List<PathPermissionDef> defs = new ArrayList<>();
        if (CollectionUtils.isEmpty(paths)) {
            return defs;
        }
        for (String path : paths) {
            defs.add(new PathPermissionDef().setPath(path));
        }
        return defs;
    }
}
