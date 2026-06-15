package org.rdlinux.ezsecurity;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.rdlinux.ezsecurity.shiro.security.filter.urlp.NginxPathMatcher;
import org.rdlinux.ezsecurity.shiro.security.filter.urlp.PathPermissionDef;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class NginxPathMatcherTest {

    @Test
    public void testMatch() {
        // 构造测试规则列表 (对应 JavaDoc 中的示例)
        List<PathPermissionDef> defs = new ArrayList<>();
        defs.add(this.createDef("= /", "rule1"));
        defs.add(this.createDef("= /login", "rule2"));
        defs.add(this.createDef("^~ /static/", "rule3"));
        defs.add(this.createDef("^~ /mobile/", "rule4"));
        defs.add(this.createDef("~ \\.(gif|jpg|png)$", "rule5")); // 注意java中转义
        defs.add(this.createDef("~ /api/v1/", "rule6"));
        defs.add(this.createDef("/api/", "rule7"));
        defs.add(this.createDef("/", "rule8"));
        defs.add(this.createDef("/admin/user", "rule9"));

        // 初始化匹配器
        NginxPathMatcher matcher = new NginxPathMatcher(defs);

        // 测试用例
        this.assertMatch(matcher, "/", "rule1"); // 精确匹配
        this.assertMatch(matcher, "/login", "rule2"); // 精确匹配
        this.assertMatch(matcher, "/static/a.jpg", "rule3"); // ^~ 前缀优先，忽略正则 rule5
        this.assertMatch(matcher, "/mobile/a.jpg", "rule4"); // ^~ 前缀优先
        this.assertMatch(matcher, "/a.png", "rule5"); // 正则匹配
        this.assertMatch(matcher, "/api/v1/user", "rule6"); // 正则匹配
        this.assertMatch(matcher, "/api/v2/user", "rule7"); // 普通前缀匹配 (rule6正则不匹配)
        this.assertMatch(matcher, "/other", "rule8"); // 兜底匹配
        this.assertMatch(matcher, "/admin/user/getUser", "rule9");
    }

    /**
     * 带尾斜杠的前缀规则应匹配不带尾斜杠的同一路径
     */
    @Test
    public void shouldMatchSamePrefixPathWithoutTrailingSlash() {
        List<PathPermissionDef> defs = new ArrayList<>();
        defs.add(this.createDef("/test/", "rule1"));
        defs.add(this.createDef("^~ /static/", "rule2"));

        NginxPathMatcher matcher = new NginxPathMatcher(defs);

        this.assertMatch(matcher, "/test", "rule1");
        this.assertMatch(matcher, "/static", "rule2");
    }

    private void assertMatch(NginxPathMatcher matcher, String uri, String expectedRuleName) {
        PathPermissionDef match = matcher.match(uri);
        Assertions.assertNotNull(match, "Should match a rule for uri: " + uri);

        Assertions.assertTrue(match.getPermissions().contains(expectedRuleName),
                String.format("URI [%s] matched [%s] but expected [%s]", uri, match.getPermissions(),
                        expectedRuleName));
    }

    private PathPermissionDef createDef(String path, String ruleName) {
        PathPermissionDef def = new PathPermissionDef();
        def.setPath(path);
        // 以此字段作为测试的标识
        Set<String> perms = new HashSet<>();
        perms.add(ruleName);
        def.setPermissions(perms);
        return def;
    }
}
