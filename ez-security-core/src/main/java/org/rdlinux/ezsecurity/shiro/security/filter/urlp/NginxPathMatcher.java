package org.rdlinux.ezsecurity.shiro.security.filter.urlp;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Nginx路径匹配器
 * <p>
 * 匹配优先级规则 (参考Nginx location匹配机制):
 * <ol>
 * <li><b>精确匹配 (=)</b>: 优先级最高。例如: {@code = /api/login}。如果匹配成功，立即返回。</li>
 * <li><b>前缀匹配 (^~)</b>: 匹配以指定字符开头的内容。例如: {@code ^~ /static/}。
 * <br>
 * 如果有多个^~规则匹配，取最长的一个。匹配成功后，<b>不再进行正则匹配</b>。
 * </li>
 * <li><b>正则匹配 (~ 或 ~*)</b>: 按列表中出现的顺序进行匹配。
 * <ul>
 * <li>{@code ~}: 区分大小写的正则匹配。例如: {@code ~ ^/api/user/.*}</li>
 * <li>{@code ~*}: 不区分大小写的正则匹配。例如: {@code ~* \.(jpg|png)$}</li>
 * </ul>
 * </li>
 * <li><b>普通前缀匹配</b>: 匹配以指定字符开头的内容。例如: {@code /api/}。
 * <br>
 * 选取匹配长度最长的一个。只有当没有匹配到正则规则时，才会使用普通前缀匹配的结果。
 * </li>
 * </ol>
 *
 * <p>
 * <b>优化说明:</b>
 * 本类在初始化时会对规则进行分类和预处理(包括正则预编译)，以提高运行时匹配效率。
 */
public class NginxPathMatcher {

    /**
     * 精确匹配映射 (=)
     */
    private final Map<String, PathPermissionDef> exactMatcherMap = new HashMap<>();
    /**
     * 前缀优先匹配列表 (^~) - 按长度降序
     */
    private final List<PathPermissionDef> prefixExactMatchers = new ArrayList<>();
    /**
     * 正则匹配列表 (~, ~*) - 按原有顺序，包含预编译Pattern
     */
    private final List<RegexRule> regexMatchers = new ArrayList<>();
    /**
     * 普通前缀匹配列表 - 按长度降序
     */
    private final List<PathPermissionDef> generalPrefixMatchers = new ArrayList<>();

    public NginxPathMatcher(List<PathPermissionDef> defs) {
        if (defs == null || defs.isEmpty()) {
            return;
        }
        this.classifyAndSort(defs);
    }

    private void classifyAndSort(List<PathPermissionDef> defs) {
        for (PathPermissionDef def : defs) {
            String path = def.getPath();
            if (path == null || path.isEmpty()) {
                continue;
            }
            path = path.trim();

            if (path.startsWith("=")) {
                // 精确匹配
                String realPath = path.substring(1).trim();
                this.exactMatcherMap.put(realPath, def);
            } else if (path.startsWith("^~")) {
                // 前缀优先匹配
                this.prefixExactMatchers.add(def);
            } else if (path.startsWith("~")) {
                // 正则匹配 (~ or ~*)
                boolean caseInsensitive = path.startsWith("~*");
                String regex = caseInsensitive ? path.substring(2).trim() : path.substring(1).trim();
                try {
                    Pattern pattern = caseInsensitive
                            ? Pattern.compile(regex, Pattern.CASE_INSENSITIVE)
                            : Pattern.compile(regex);
                    this.regexMatchers.add(new RegexRule(pattern, def));
                } catch (Exception ignored) {
                    // 忽略无效正则
                }
            } else {
                // 普通前缀
                this.generalPrefixMatchers.add(def);
            }
        }

        // 排序：前缀匹配按长度降序
        Comparator<PathPermissionDef> lenComparator = Comparator.comparingInt(
                (PathPermissionDef o) -> this.getEffectivePath(o.getPath()).length()).reversed();

        this.prefixExactMatchers.sort(lenComparator);
        this.generalPrefixMatchers.sort(lenComparator);
    }

    /**
     * 匹配最符合规则的路径定义
     *
     * @param requestUri 请求URI
     * @return 匹配到的路径定义, 如果没有匹配到则返回null
     */
    public PathPermissionDef match(String requestUri) {
        if (requestUri == null || requestUri.isEmpty()) {
            return null;
        }

        // 1. 精确匹配 (=), O(1)
        PathPermissionDef exactMatch = this.exactMatcherMap.get(requestUri);
        if (exactMatch != null) {
            return exactMatch;
        }

        // 2. 前缀优先匹配 (^~), 遍历有序列表
        for (PathPermissionDef def : this.prefixExactMatchers) {
            String effectivePath = this.getEffectivePath(def.getPath());
            if (this.matchPrefix(requestUri, effectivePath)) {
                return def;
            }
        }

        // 3. 正则匹配 (~, ~*), 顺序遍历预编译Pattern
        for (RegexRule rule : this.regexMatchers) {
            if (rule.pattern.matcher(requestUri).find()) {
                return rule.def;
            }
        }

        // 4. 普通前缀匹配, 遍历有序列表
        for (PathPermissionDef def : this.generalPrefixMatchers) {
            // 普通前缀不需要剔除修饰符，因为分类时已经确保是普通路径
            String path = def.getPath().trim();
            if (this.matchPrefix(requestUri, path)) {
                return def;
            }
        }

        return null;
    }

    /**
     * 判断请求URI是否命中前缀规则
     *
     * @param requestUri 请求URI
     * @param prefixPath 前缀路径
     * @return 是否命中
     */
    private boolean matchPrefix(String requestUri, String prefixPath) {
        if (requestUri.startsWith(prefixPath)) {
            return true;
        }
        return prefixPath.endsWith("/") && prefixPath.length() > 1 &&
                requestUri.equals(prefixPath.substring(0, prefixPath.length() - 1));
    }

    private String getEffectivePath(String rawPath) {
        if (rawPath == null) {
            return "";
        }
        rawPath = rawPath.trim();
        if (rawPath.startsWith("^~")) {
            return rawPath.substring(2).trim();
        }
        return rawPath;
    }

    /**
     * 内部类：正则规则包装
     */
    private static class RegexRule {
        Pattern pattern;
        PathPermissionDef def;

        public RegexRule(Pattern pattern, PathPermissionDef def) {
            this.pattern = pattern;
            this.def = def;
        }
    }
}
