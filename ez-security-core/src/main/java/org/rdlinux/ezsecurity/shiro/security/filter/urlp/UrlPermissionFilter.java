package org.rdlinux.ezsecurity.shiro.security.filter.urlp;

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
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * URL权限拦截器 (仿Nginx匹配规则)
 */
@Slf4j
public class UrlPermissionFilter extends AdviceFilter {
    public static final String NAME = "urlPermissionFilter";

    private final PathPermissionProvider pathPermissionProvider;
    /**
     * 缓存的路径匹配器 (包含预处理的规则)
     */
    private volatile NginxPathMatcher nginxPathMatcher;
    /**
     * 匹配结果缓存 URI -> Def
     */
    private final Map<String, PathPermissionDef> matchCache = new ConcurrentHashMap<>();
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
                    log.error("Failed to refresh UrlPermissionFilter rules", e);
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
            this.matchCache.clear();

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
        if (!this.initialized) {
            synchronized (this) {
                if (!this.initialized) {
                    this.init();
                }
            }
        }

        if (!(request instanceof HttpServletRequest)) {
            return true;
        }
        HttpServletRequest httpRequest = (HttpServletRequest) request;
        String requestUri = httpRequest.getRequestURI();

        NginxPathMatcher matcher = this.nginxPathMatcher;
        if (matcher == null) {
            throw new IllegalStateException("UrlPermissionFilter rules are not initialized");
        }

        // 尝试从缓存获取匹配结果
        PathPermissionDef matchDef = this.matchCache.computeIfAbsent(requestUri, uri -> {
            PathPermissionDef found = matcher.match(uri);
            return found == null ? NULL_DEF : found;
        });

        // 如果是NULL_DEF，说明没有匹配到规则
        if (matchDef == NULL_DEF) {
            return true;
        }

        // 需要登录校验
        if (matchDef.isNeedLogin()) {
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
}
