package org.rdlinux.ezsecurity.shiro.security.profile;

import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.rdlinux.ezsecurity.utils.Assert;

import java.io.Serializable;
import java.util.HashMap;
import java.util.Map;

@Getter
@Setter
@NoArgsConstructor
public class SubjectProfile implements Serializable {
    private static final long serialVersionUID = -8555709398975125873L;
    /**
     * 会话方id
     */
    private String id;
    /**
     * 会话方其它信息
     */
    private Map<String, Object> attributes = new HashMap<>();
    /**
     * 会话方认证类型
     */
    private String authType;

    public SubjectProfile(String id) {
        Assert.notEmpty(id, "id can not be null");
        this.id = id;
    }

    public SubjectProfile(String id, String authType) {
        Assert.notEmpty(id, "id can not be null");
        Assert.notEmpty(authType, "authType can not be null");
        this.id = id;
        this.authType = authType;
    }

    /**
     * 添加属性
     */
    public void addAttribute(String key, Object value) {
        if (this.attributes == null) {
            this.attributes = new HashMap<>();
        }
        this.attributes.put(key, value);
    }

    /**
     * 获取属性
     */
    @SuppressWarnings("unchecked")
    public <T> T getAttribute(String key) {
        if (this.attributes == null) {
            return null;
        }
        return (T) this.attributes.get(key);
    }

    public Map<String, Object> getAttributes() {
        if (this.attributes == null) {
            this.attributes = new HashMap<>();
        }
        return this.attributes;
    }

    public void setAttributes(Map<String, Object> attributes) {
        this.attributes = attributes;
    }
}
