package org.rdlinux.ezsecurity.constant;

import java.util.HashMap;
import java.util.Map;

/**
 * 错误码常量
 */
public class ErrorConstant {
    /**
     * 错误信息
     */
    public static final Map<Integer, String> CODE_MAP_MSG = new HashMap<>();
    /**
     * 未认证
     */
    public static int UN_AUTHENTICATED = 1203;
    /**
     * 未授权
     */
    public static int UN_AUTHORIZED = 1403;

    static {
        CODE_MAP_MSG.put(UN_AUTHENTICATED, "未认证");
        CODE_MAP_MSG.put(UN_AUTHORIZED, "未授权");
    }

    public static String getMsg(int code) {
        return CODE_MAP_MSG.get(code);
    }
}
