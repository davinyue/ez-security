package org.rdlinux.ezsecurity.shiro.security.credentials;

import lombok.Getter;
import lombok.Setter;

import java.util.HashMap;
import java.util.Map;

/**
 * 凭证
 */
@Getter
@Setter
public class Credentials {
    /**
     * 默认key
     */
    public static final String DEFAULT_KEY = "default";
    /**
     * 凭证存储, k-v形式
     */
    private Map<String, String> credentialsValue;

    public Credentials(String key, String value) {
        this.credentialsValue = new HashMap<>();
        this.credentialsValue.put(key, value);
    }

    public Credentials(String value) {
        this.credentialsValue = new HashMap<>();
        this.credentialsValue.put(DEFAULT_KEY, value);
    }

    public Credentials(Map<String, String> credentialsValue) {
        this.credentialsValue = credentialsValue;
    }

    public void add(String key, String value) {
        this.credentialsValue.put(key, value);
    }

    public void add(String value) {
        this.credentialsValue.put(DEFAULT_KEY, value);
    }

    /**
     * 获取凭证
     */
    public String get(String key) {
        return this.credentialsValue.get(key);
    }

    /**
     * 获取凭证
     */
    public String get() {
        return this.credentialsValue.get(DEFAULT_KEY);
    }
}
